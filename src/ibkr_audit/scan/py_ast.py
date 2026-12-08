"""Python AST static scanner for ib_async 3.0 and 23x5 order parameter checks (D2)."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from ibkr_audit.models import CheckResult, EvidenceItem, merge_same_line_checks
from ibkr_audit.rules import build_check_from_rule, get_rule_index

_IBKR_MODULES = frozenset({"ib_async", "ib_insync", "ibapi"})
_IB_ASYNC_FAMILY = frozenset({"ib_async", "ib_insync"})

_FUNDAMENTAL_METHODS = frozenset(
    {
        "reqFundamentalData",
        "reqFundamentalDataAsync",
        "reqFundamentalsDataProtoBuf",
        "cancelFundamentalData",
        "cancelFundamentalsDataProtoBuf",
    }
)
_FUNDAMENTAL_CALLBACKS = frozenset({"fundamentalData", "fundamentalsDataProtoBuf"})

# Verified Decimal | None fields in ib_async 3.0 (excluding Ticker.bid/ask/last and bare .close).
_DECIMAL_ATTRS = frozenset(
    {
        "lmtPrice",
        "auxPrice",
        "totalQuantity",
        "filledQuantity",
        "avgCost",
        "position",
        "avgFillPrice",
        "shares",
        "price",
        "commissionAndFees",
        "realizedPNL",
        "open",
        "high",
        "low",
    }
)

_IBKR_ORDER_AND_CONTRACT_CTORS = frozenset(
    {
        "Order",
        "LimitOrder",
        "MarketOrder",
        "StopOrder",
        "StopLimitOrder",
        "Contract",
        "Stock",
        "Future",
        "Option",
        "Forex",
    }
)

_IBKR_RECORD_LIST_METHODS = frozenset(
    {
        "positions",
        "accountValues",
        "portfolio",
        "fills",
        "reqHistoricalData",
        "reqHistoricalDataAsync",
        "reqExecutions",
        "reqExecutionsAsync",
    }
)

_IBKR_HIST_NAMES = frozenset({"HistogramData", "reqHistogramData", "reqHistogramDataAsync"})

_TIF_ATTR_RULES: dict[str, tuple[str, str]] = {
    "Overnight": ("tif", "V1051-TIF-001"),
    "Overnight+Day": ("tif", "V1051-TIF-002"),
}


def _relative_display_path(root: Path, file_path: Path) -> str:
    """Return POSIX path relative to root when possible."""
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def _line_snippet(lines: list[str], lineno: int) -> str:
    """Safely fetch trimmed source line for a 1-based line number."""
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _root_name(node: ast.AST) -> str | None:
    """Extract the root identifier name for simple Name or Attribute chains."""
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        cur = cur.value
    if isinstance(cur, ast.Name):
        return cur.id
    return None


def _call_name(call: ast.Call) -> str | None:
    """Extract function or method name from an ast.Call node."""
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _is_float_literal(node: ast.AST) -> bool:
    """Return True if node is a Python float literal (including unary negative)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, float):
        return True
    return bool(
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.USub, ast.UAdd))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, float)
    )


def _is_decimal_field_access(node: ast.AST, bar_vars: set[str]) -> bool:
    """Return True if node accesses a verified Decimal | None IBKR field."""
    if not isinstance(node, ast.Attribute):
        return False
    if node.attr in _DECIMAL_ATTRS:
        if node.attr in {"open", "high", "low"}:
            recv = _root_name(node.value)
            if recv is not None and any(tok in recv.lower() for tok in ("tick", "df", "frame")):
                return False
        return True
    if node.attr == "close":
        recv = _root_name(node.value)
        return recv is not None and recv in bar_vars
    return False


def _is_int_index_node(slice_node: ast.AST) -> bool:
    """Return True if subscript slice is a non-boolean integer literal."""
    return (
        isinstance(slice_node, ast.Constant)
        and isinstance(slice_node.value, int)
        and not isinstance(slice_node.value, bool)
    )


def _is_record_list_call(node: ast.AST) -> bool:
    """Return True if node calls an IBKR method returning hot-path dataclass lists."""
    return isinstance(node, ast.Call) and _call_name(node) in _IBKR_RECORD_LIST_METHODS


def _is_hist_expr(node: ast.AST) -> bool:
    """Return True if expression constructs or requests HistogramData."""
    return isinstance(node, ast.Call) and _call_name(node) in _IBKR_HIST_NAMES


def _is_bar_list_expr(node: ast.AST) -> bool:
    """Return True if expression requests BarData items."""
    if isinstance(node, ast.Call):
        name = _call_name(node)
        return name in {"reqHistoricalData", "reqHistoricalDataAsync", "BarData"}
    return False


class _FileContextCollector(ast.NodeVisitor):
    """First-pass collector for IBKR imports, math/json/util aliases, and context."""

    def __init__(self) -> None:
        self.ib_insync_imports: list[tuple[int, int]] = []
        self.nest_asyncio_imports: list[tuple[int, int]] = []
        self.has_ib_async_import: bool = False
        self.has_ibapi_import: bool = False
        self.has_ibkr_ctor_signal: bool = False
        self.math_aliases: set[str] = set()
        self.isnan_names: set[str] = set()
        self.json_aliases: set[str] = set()
        self.dumps_names: set[str] = set()
        self.util_aliases: set[str] = set()
        self.is_nan_names: set[str] = set()
        self.asdict_names: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            top = alias.name.split(".", 1)[0]
            bound = alias.asname or top
            if top == "ib_insync":
                self.ib_insync_imports.append((node.lineno, node.col_offset + 1))
                self.has_ib_async_import = True
            elif top in _IB_ASYNC_FAMILY:
                self.has_ib_async_import = True
            elif top == "ibapi":
                self.has_ibapi_import = True
            elif top == "nest_asyncio":
                self.nest_asyncio_imports.append((node.lineno, node.col_offset + 1))
            elif top == "math":
                self.math_aliases.add(bound)
            elif top == "json":
                self.json_aliases.add(bound)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        top = mod.split(".", 1)[0]
        if top == "ib_insync":
            self.ib_insync_imports.append((node.lineno, node.col_offset + 1))
            self.has_ib_async_import = True
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "util":
                    self.util_aliases.add(bound)
                elif alias.name == "isNan":
                    self.is_nan_names.add(bound)
        elif top in _IB_ASYNC_FAMILY:
            self.has_ib_async_import = True
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "util":
                    self.util_aliases.add(bound)
                elif alias.name == "isNan":
                    self.is_nan_names.add(bound)
        elif top == "ibapi":
            self.has_ibapi_import = True
        elif mod == "nest_asyncio" or top == "nest_asyncio":
            self.nest_asyncio_imports.append((node.lineno, node.col_offset + 1))
        elif mod == "math":
            for alias in node.names:
                if alias.name == "isnan":
                    self.isnan_names.add(alias.asname or alias.name)
        elif mod == "json":
            for alias in node.names:
                if alias.name == "dumps":
                    self.dumps_names.add(alias.asname or alias.name)
        elif mod == "dataclasses":
            for alias in node.names:
                if alias.name == "asdict":
                    self.asdict_names.add(alias.asname or alias.name)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if name in _IBKR_ORDER_AND_CONTRACT_CTORS:
            kw_names = {kw.arg for kw in node.keywords if kw.arg}
            if kw_names & {"tif", "lmtPrice", "includeOvernight", "secType", "exchange"}:
                self.has_ibkr_ctor_signal = True
        self.generic_visit(node)

    @property
    def is_ibkr_context(self) -> bool:
        return self.has_ib_async_import or self.has_ibapi_import or self.has_ibkr_ctor_signal

    @property
    def is_ib_async_context(self) -> bool:
        return self.has_ib_async_import or (self.has_ibkr_ctor_signal and not self.has_ibapi_import)


class _AstRuleScanner:
    """AST rule evaluator operating on a single parsed Python file."""

    def __init__(
        self,
        rel_file: str,
        lines: list[str],
        ctx: _FileContextCollector,
        rule_index: dict[str, dict[str, Any]],
    ) -> None:
        self.rel_file = rel_file
        self.lines = lines
        self.ctx = ctx
        self.rule_index = rule_index
        self.findings: list[CheckResult] = []
        self._seen: set[tuple[str, int, int | None]] = set()

    def _emit(self, rule_id: str, lineno: int, col: int | None = None) -> None:
        key = (rule_id, lineno, col)
        if key in self._seen:
            return
        self._seen.add(key)
        ev = EvidenceItem(
            file=self.rel_file,
            line=lineno,
            column=col,
            snippet=_line_snippet(self.lines, lineno),
        )
        self.findings.append(build_check_from_rule(rule_id, [ev], self.rule_index))

    def scan_module(self, tree: ast.Module) -> list[CheckResult]:
        for lineno, col in self.ctx.ib_insync_imports:
            self._emit("V178-DEP-002", lineno, col)

        if not self.ctx.is_ibkr_context:
            return self.findings

        for lineno, col in self.ctx.nest_asyncio_imports:
            self._emit("V1051-DEP-002", lineno, col)

        self._scan_block(
            tree.body,
            record_vars=set(),
            record_list_vars=set(),
            hist_vars=set(),
            bar_vars=set(),
        )
        return merge_same_line_checks(self.findings)

    def _scan_block(
        self,
        stmts: list[ast.stmt],
        *,
        record_vars: set[str],
        record_list_vars: set[str],
        hist_vars: set[str],
        bar_vars: set[str],
    ) -> None:
        """Walk statements sequentially so rebindings clear stale record tracking."""
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name in _FUNDAMENTAL_CALLBACKS:
                    self._emit("V1051-DEP-003", stmt.lineno, stmt.col_offset + 1)
                fn_records = {
                    arg.arg
                    for arg in (*stmt.args.posonlyargs, *stmt.args.args, *stmt.args.kwonlyargs)
                    if arg.annotation
                    and isinstance(arg.annotation, ast.Name)
                    and arg.annotation.id in {"Position", "Fill", "AccountValue", "PortfolioItem"}
                }
                fn_hist = {
                    arg.arg
                    for arg in (*stmt.args.posonlyargs, *stmt.args.args, *stmt.args.kwonlyargs)
                    if arg.annotation
                    and isinstance(arg.annotation, ast.Name)
                    and arg.annotation.id == "HistogramData"
                }
                self._scan_block(
                    stmt.body,
                    record_vars=fn_records,
                    record_list_vars=set(),
                    hist_vars=fn_hist,
                    bar_vars=set(),
                )
                continue

            if isinstance(stmt, ast.ClassDef):
                self._scan_block(
                    stmt.body,
                    record_vars=set(),
                    record_list_vars=set(),
                    hist_vars=set(),
                    bar_vars=set(),
                )
                continue

            if isinstance(stmt, ast.For):
                self._scan_expr(
                    stmt.iter,
                    record_vars=record_vars,
                    record_list_vars=record_list_vars,
                    hist_vars=hist_vars,
                    bar_vars=bar_vars,
                )
                loop_records = set(record_vars)
                loop_bars = set(bar_vars)
                if isinstance(stmt.target, ast.Name):
                    target_name = stmt.target.id
                    if _is_record_list_call(stmt.iter) or (
                        isinstance(stmt.iter, ast.Name) and stmt.iter.id in record_list_vars
                    ):
                        loop_records.add(target_name)
                    else:
                        loop_records.discard(target_name)
                    if _is_bar_list_expr(stmt.iter):
                        loop_bars.add(target_name)
                self._scan_block(
                    stmt.body,
                    record_vars=loop_records,
                    record_list_vars=set(record_list_vars),
                    hist_vars=set(hist_vars),
                    bar_vars=loop_bars,
                )
                if stmt.orelse:
                    self._scan_block(
                        stmt.orelse,
                        record_vars=set(record_vars),
                        record_list_vars=set(record_list_vars),
                        hist_vars=set(hist_vars),
                        bar_vars=set(bar_vars),
                    )
                continue

            if isinstance(stmt, ast.If):
                self._scan_expr(
                    stmt.test,
                    record_vars=record_vars,
                    record_list_vars=record_list_vars,
                    hist_vars=hist_vars,
                    bar_vars=bar_vars,
                )
                self._scan_block(
                    stmt.body,
                    record_vars=set(record_vars),
                    record_list_vars=set(record_list_vars),
                    hist_vars=set(hist_vars),
                    bar_vars=set(bar_vars),
                )
                if stmt.orelse:
                    self._scan_block(
                        stmt.orelse,
                        record_vars=set(record_vars),
                        record_list_vars=set(record_list_vars),
                        hist_vars=set(hist_vars),
                        bar_vars=set(bar_vars),
                    )
                continue

            if isinstance(stmt, ast.Try):
                self._scan_block(
                    stmt.body,
                    record_vars=set(record_vars),
                    record_list_vars=set(record_list_vars),
                    hist_vars=set(hist_vars),
                    bar_vars=set(bar_vars),
                )
                for handler in stmt.handlers:
                    self._scan_block(
                        handler.body,
                        record_vars=set(record_vars),
                        record_list_vars=set(record_list_vars),
                        hist_vars=set(hist_vars),
                        bar_vars=set(bar_vars),
                    )
                if stmt.orelse:
                    self._scan_block(
                        stmt.orelse,
                        record_vars=set(record_vars),
                        record_list_vars=set(record_list_vars),
                        hist_vars=set(hist_vars),
                        bar_vars=set(bar_vars),
                    )
                if stmt.finalbody:
                    self._scan_block(
                        stmt.finalbody,
                        record_vars=set(record_vars),
                        record_list_vars=set(record_list_vars),
                        hist_vars=set(hist_vars),
                        bar_vars=set(bar_vars),
                    )
                continue

            if isinstance(stmt, ast.With):
                for item in stmt.items:
                    self._scan_expr(
                        item.context_expr,
                        record_vars=record_vars,
                        record_list_vars=record_list_vars,
                        hist_vars=hist_vars,
                        bar_vars=bar_vars,
                    )
                self._scan_block(
                    stmt.body,
                    record_vars=set(record_vars),
                    record_list_vars=set(record_list_vars),
                    hist_vars=set(hist_vars),
                    bar_vars=set(bar_vars),
                )
                continue

            if isinstance(stmt, ast.Assign):
                self._handle_assign(
                    stmt,
                    record_vars=record_vars,
                    record_list_vars=record_list_vars,
                    hist_vars=hist_vars,
                    bar_vars=bar_vars,
                )
                continue

            if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                self._scan_expr(
                    stmt.value,
                    record_vars=record_vars,
                    record_list_vars=record_list_vars,
                    hist_vars=hist_vars,
                    bar_vars=bar_vars,
                )
                if isinstance(stmt.target, ast.Name):
                    self._update_var_binding(
                        stmt.target.id,
                        stmt.value,
                        record_vars=record_vars,
                        record_list_vars=record_list_vars,
                        hist_vars=hist_vars,
                        bar_vars=bar_vars,
                    )
                continue

            self._scan_expr(
                stmt,
                record_vars=record_vars,
                record_list_vars=record_list_vars,
                hist_vars=hist_vars,
                bar_vars=bar_vars,
            )

    def _update_var_binding(
        self,
        var_name: str,
        value: ast.AST,
        *,
        record_vars: set[str],
        record_list_vars: set[str],
        hist_vars: set[str],
        bar_vars: set[str],
    ) -> None:
        """Update or clear tracked variable sets upon assignment."""
        record_vars.discard(var_name)
        record_list_vars.discard(var_name)
        hist_vars.discard(var_name)
        bar_vars.discard(var_name)

        if _is_record_list_call(value):
            record_list_vars.add(var_name)
        elif (
            isinstance(value, ast.Subscript)
            and isinstance(value.value, ast.Name)
            and value.value.id in record_list_vars
            and _is_int_index_node(value.slice)
        ):
            record_vars.add(var_name)

        if _is_hist_expr(value):
            hist_vars.add(var_name)
        if _is_bar_list_expr(value):
            bar_vars.add(var_name)

    def _handle_assign(
        self,
        stmt: ast.Assign,
        *,
        record_vars: set[str],
        record_list_vars: set[str],
        hist_vars: set[str],
        bar_vars: set[str],
    ) -> None:
        """Check order/contract attribute assignments and update variable bindings."""
        for target in stmt.targets:
            if isinstance(target, ast.Attribute):
                self._check_attr_assignment(target, stmt.value, stmt.lineno)

        self._scan_expr(
            stmt.value,
            record_vars=record_vars,
            record_list_vars=record_list_vars,
            hist_vars=hist_vars,
            bar_vars=bar_vars,
        )

        for target in stmt.targets:
            if isinstance(target, ast.Name):
                self._update_var_binding(
                    target.id,
                    stmt.value,
                    record_vars=record_vars,
                    record_list_vars=record_list_vars,
                    hist_vars=hist_vars,
                    bar_vars=bar_vars,
                )

    def _check_attr_assignment(self, target: ast.Attribute, value: ast.AST, lineno: int) -> None:
        """Check deprecated TIF, OVERNIGHT venue, and includeOvernight attributes."""
        attr = target.attr
        col = target.col_offset + 1
        if attr == "tif" and isinstance(value, ast.Constant) and isinstance(value.value, str):
            rule_pair = _TIF_ATTR_RULES.get(value.value)
            if rule_pair is not None:
                self._emit(rule_pair[1], lineno, col)
        elif (
            attr in {"exchange", "primaryExchange"}
            and isinstance(value, ast.Constant)
            and value.value == "OVERNIGHT"
        ):
            self._emit("V1051-TIF-003", lineno, col)
        elif attr == "includeOvernight":
            self._emit("V1051-TIF-004", lineno, col)
        elif attr == "conditionsIncludeOvernight":
            self._emit("V1051-TIF-005", lineno, col)

    def _scan_expr(
        self,
        node: ast.AST,
        *,
        record_vars: set[str],
        record_list_vars: set[str],
        hist_vars: set[str],
        bar_vars: set[str],
    ) -> None:
        """Walk an expression or non-binding statement subtree."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.BinOp):
                self._check_binop(sub, bar_vars)
            elif isinstance(sub, ast.Call):
                self._check_call(
                    sub,
                    record_vars=record_vars,
                    record_list_vars=record_list_vars,
                    bar_vars=bar_vars,
                )
            elif isinstance(sub, ast.Attribute):
                self._check_attribute(sub, hist_vars)
            elif isinstance(sub, ast.Name):
                if sub.id == "FUNDAMENTAL_RATIOS":
                    self._emit("V1051-DEP-003", sub.lineno, sub.col_offset + 1)
                elif sub.id == "UNSET_DOUBLE" and self.ctx.is_ib_async_context:
                    self._emit("V1051-NUM-006", sub.lineno, sub.col_offset + 1)
            elif isinstance(sub, ast.Subscript):
                self._check_subscript(
                    sub,
                    record_vars=record_vars,
                    record_list_vars=record_list_vars,
                )

    def _check_binop(self, node: ast.BinOp, bar_vars: set[str]) -> None:
        """Check + - * / mixing verified Decimal | None fields with float literals."""
        if not self.ctx.is_ib_async_context:
            return
        if not isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div)):
            return
        left_dec = _is_decimal_field_access(node.left, bar_vars)
        right_dec = _is_decimal_field_access(node.right, bar_vars)
        if (left_dec and _is_float_literal(node.right)) or (
            right_dec and _is_float_literal(node.left)
        ):
            self._emit("V1051-NUM-002", node.lineno, node.col_offset + 1)

    def _check_call(
        self,
        node: ast.Call,
        *,
        record_vars: set[str],
        record_list_vars: set[str],
        bar_vars: set[str],
    ) -> None:
        """Check API calls, math.isnan, util.isNan, json.dumps, ._asdict, and order kwargs."""
        name = _call_name(node)
        col = node.col_offset + 1

        if name in _FUNDAMENTAL_METHODS:
            self._emit("V1051-DEP-003", node.lineno, col)

        if name == "reqMktData":
            self._check_req_mkt_data_ticks(node)

        if name in _IBKR_ORDER_AND_CONTRACT_CTORS:
            self._check_ctor_keywords(node)

        if not self.ctx.is_ib_async_context:
            return

        if (
            self._is_math_isnan_call(node)
            and node.args
            and _is_decimal_field_access(node.args[0], bar_vars)
        ):
            self._emit("V1051-NUM-001", node.lineno, col)

        if self._is_util_isnan_call(node):
            self._emit("V1051-NUM-006", node.lineno, col)

        if (
            name == "float"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and node.args[0].value.strip().lower() == "nan"
        ):
            self._emit("V1051-NUM-006", node.lineno, col)

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "_asdict"
            and not node.args
            and not node.keywords
        ):
            self._emit("V1051-REC-001", node.lineno, col)

        if self._is_json_dumps_call(node):
            self._check_json_dumps_arg(
                node,
                record_vars=record_vars,
                record_list_vars=record_list_vars,
                bar_vars=bar_vars,
            )

    def _check_req_mkt_data_ticks(self, node: ast.Call) -> None:
        """Check genericTickList for tick 47 (FUNDAMENTAL_RATIOS)."""
        tick_arg: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
        for kw in node.keywords:
            if kw.arg == "genericTickList":
                tick_arg = kw.value
        if (
            isinstance(tick_arg, ast.Constant)
            and isinstance(tick_arg.value, str)
            and "47" in {part.strip() for part in tick_arg.value.split(",")}
        ):
            self._emit("V1051-DEP-003", node.lineno, node.col_offset + 1)

    def _check_ctor_keywords(self, node: ast.Call) -> None:
        """Check Order/Contract positional exchange and keyword args for deprecated params."""
        name = _call_name(node)
        if (
            name in {"Stock", "Future", "Option", "Forex"}
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value == "OVERNIGHT"
        ):
            self._emit("V1051-TIF-003", node.lineno, node.args[1].col_offset + 1)

        for kw in node.keywords:
            col = kw.col_offset + 1
            if kw.arg == "tif" and isinstance(kw.value, ast.Constant):
                if kw.value.value == "Overnight":
                    self._emit("V1051-TIF-001", node.lineno, col)
                elif kw.value.value == "Overnight+Day":
                    self._emit("V1051-TIF-002", node.lineno, col)
            elif kw.arg in {"exchange", "primaryExchange"} and isinstance(kw.value, ast.Constant):
                if kw.value.value == "OVERNIGHT":
                    self._emit("V1051-TIF-003", node.lineno, col)
            elif kw.arg == "includeOvernight":
                self._emit("V1051-TIF-004", node.lineno, col)
            elif kw.arg == "conditionsIncludeOvernight":
                self._emit("V1051-TIF-005", node.lineno, col)

    def _is_math_isnan_call(self, node: ast.Call) -> bool:
        if isinstance(node.func, ast.Name) and node.func.id in self.ctx.isnan_names:
            return True
        return (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "isnan"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.ctx.math_aliases
        )

    def _is_util_isnan_call(self, node: ast.Call) -> bool:
        if isinstance(node.func, ast.Name) and node.func.id in self.ctx.is_nan_names:
            return True
        return (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "isNan"
            and isinstance(node.func.value, ast.Name)
            and (node.func.value.id in self.ctx.util_aliases or node.func.value.id == "util")
        )

    def _is_json_dumps_call(self, node: ast.Call) -> bool:
        if isinstance(node.func, ast.Name) and node.func.id in self.ctx.dumps_names:
            return True
        return (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "dumps"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in self.ctx.json_aliases
        )

    def _check_json_dumps_arg(
        self,
        node: ast.Call,
        *,
        record_vars: set[str],
        record_list_vars: set[str],
        bar_vars: set[str],
    ) -> None:
        kw_names = {kw.arg for kw in node.keywords if kw.arg}
        if "default" in kw_names or "cls" in kw_names or not node.args:
            return
        for sub in ast.walk(node.args[0]):
            if isinstance(sub, ast.Name) and sub.id in (record_vars | record_list_vars):
                self._emit("V1051-NUM-005", node.lineno, node.col_offset + 1)
                return
            if _is_decimal_field_access(sub, bar_vars):
                self._emit("V1051-NUM-005", node.lineno, node.col_offset + 1)
                return
            if isinstance(sub, ast.Call):
                cname = _call_name(sub)
                if cname == "asdict" or (
                    isinstance(sub.func, ast.Attribute) and sub.func.attr == "asdict"
                ):
                    self._emit("V1051-NUM-005", node.lineno, node.col_offset + 1)
                    return

    def _check_attribute(self, node: ast.Attribute, hist_vars: set[str]) -> None:
        if node.attr == "fundamentalRatios":
            self._emit("V1051-DEP-003", node.lineno, node.col_offset + 1)
            return
        if not self.ctx.is_ib_async_context:
            return
        if node.attr == "commission":
            self._emit("V1051-NUM-004", node.lineno, node.col_offset + 1)
        elif node.attr == "count":
            recv = _root_name(node.value)
            if _is_hist_expr(node.value) or (
                recv is not None and (recv in hist_vars or "hist" in recv.lower())
            ):
                self._emit("V1051-NUM-003", node.lineno, node.col_offset + 1)

    def _check_subscript(
        self,
        node: ast.Subscript,
        *,
        record_vars: set[str],
        record_list_vars: set[str],
    ) -> None:
        if not self.ctx.is_ib_async_context or not _is_int_index_node(node.slice):
            return
        if (isinstance(node.value, ast.Name) and node.value.id in record_vars) or (
            isinstance(node.value, ast.Subscript)
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id in record_list_vars
            and _is_int_index_node(node.value.slice)
        ):
            self._emit("V1051-REC-002", node.lineno, node.col_offset + 1)


def scan_python_ast(root: Path, files: list[Path]) -> list[CheckResult]:
    """Scan Python files via ast for 2.x/3.0 breaking changes and order parameters."""
    rule_index = get_rule_index()
    findings: list[CheckResult] = []
    for file_path in files:
        if file_path.suffix.lower() not in {".py", ".pyi"}:
            continue
        try:
            source = file_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(file_path))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue

        collector = _FileContextCollector()
        collector.visit(tree)
        scanner = _AstRuleScanner(
            rel_file=_relative_display_path(root, file_path),
            lines=source.splitlines(),
            ctx=collector,
            rule_index=rule_index,
        )
        findings.extend(scanner.scan_module(tree))
    return findings
