import logging

from mapper.lifecycle import LifecycleManager
from mapper.parameter_store import ParameterStore
from mapper.context_manager import ContextManager
from mapper.mapper import Mapper
from mapper.query_executor import HAPPY_PATH

from COMMISSIONING.alphabet import CommInputSymbol, CommOutputSymbol
from COMMISSIONING.mapper import CommMapper

logger = logging.getLogger(__name__)

PASE_PREFIX = HAPPY_PATH[:4]

_FAILURE_OUTPUTS = {CommOutputSymbol.SESSION_ERROR, CommOutputSymbol.TIMEOUT,
                    CommOutputSymbol.AUTH_FAILED, CommOutputSymbol.INVALID_STATE}


class CommQueryExecutor:
    def __init__(self, lifecycle: LifecycleManager, store: ParameterStore):
        self.lifecycle = lifecycle
        self.store     = store

    def run(self, symbols: list[CommInputSymbol]):
        self.lifecycle.reset()
        self.store.reset()

        ctx  = ContextManager()
        proc = self.lifecycle.get_chiptool_proc()
        base = Mapper(self.store, proc, ctx)

        prefix_outputs = []
        for sym in PASE_PREFIX:
            out = base.execute(sym)
            prefix_outputs.append(out)
            logger.info("[prefix] %-28s -> %s", sym.name, out.name)

        comm = CommMapper(self.store, base, self.lifecycle)
        results = []
        for symbol in symbols:
            out = comm.execute(symbol)
            results.append((symbol, out))
            logger.info("%-28s -> %s", symbol.name, out.name)
            if out in _FAILURE_OUTPUTS:
                logger.warning("COMM symbol %s failed with %s -- stopping sequence", symbol.name, out.name)
                break
        return prefix_outputs, results
