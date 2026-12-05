import logging

from mapper.lifecycle import LifecycleManager
from mapper.parameter_store import ParameterStore
from mapper.context_manager import ContextManager
from mapper.mapper import Mapper
from mapper.query_executor import HAPPY_PATH

from CASE.alphabet import CaseInputSymbol, CaseOutputSymbol
from CASE.mapper import CaseMapper

logger = logging.getLogger(__name__)

COMM_PREFIX = HAPPY_PATH[:12]

_FAILURE_OUTPUTS = {CaseOutputSymbol.SESSION_ERROR, CaseOutputSymbol.TIMEOUT,
                    CaseOutputSymbol.AUTH_FAILED, CaseOutputSymbol.INVALID_STATE}


class CaseQueryExecutor:
    def __init__(self, lifecycle: LifecycleManager, store: ParameterStore):
        self.lifecycle = lifecycle
        self.store     = store

    def run(self, symbols: list[CaseInputSymbol]):
        self.lifecycle.reset()
        self.store.reset()

        ctx  = ContextManager()
        proc = self.lifecycle.get_chiptool_proc()
        base = Mapper(self.store, proc, ctx)

        prefix_outputs = []
        for sym in COMM_PREFIX:
            out = base.execute(sym)
            prefix_outputs.append(out)
            logger.info("[prefix] %-28s -> %s", sym.name, out.name)

        case = CaseMapper(self.store, base)
        results = []
        for symbol in symbols:
            out = case.execute(symbol)
            results.append((symbol, out))
            logger.info("%-28s -> %s", symbol.name, out.name)
            if out in _FAILURE_OUTPUTS:
                logger.warning("CASE symbol %s failed with %s -- stopping sequence", symbol.name, out.name)
                break
        return prefix_outputs, results
