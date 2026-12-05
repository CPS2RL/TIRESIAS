import logging

from mapper.lifecycle import LifecycleManager
from mapper.parameter_store import ParameterStore
from mapper.context_manager import ContextManager
from mapper.mapper import Mapper

from PASE.alphabet import PaseInputSymbol, PaseOutputSymbol
from PASE.mapper import PaseMapper

logger = logging.getLogger(__name__)

_FAILURE_OUTPUTS = {PaseOutputSymbol.SESSION_ERROR, PaseOutputSymbol.TIMEOUT,
                    PaseOutputSymbol.AUTH_FAILED}


class PaseQueryExecutor:
    def __init__(self, lifecycle: LifecycleManager, store: ParameterStore):
        self.lifecycle = lifecycle
        self.store     = store

    def run(self, symbols: list[PaseInputSymbol]) -> list[tuple[PaseInputSymbol, PaseOutputSymbol]]:
        try:
            self.lifecycle.reset()
            self.store.reset()
            ctx  = ContextManager()
            proc = self.lifecycle.get_chiptool_proc()
            base = Mapper(self.store, proc, ctx)
            pase = PaseMapper(self.store, base)
            results = []
            for symbol in symbols:
                out = pase.execute(symbol)
                results.append((symbol, out))
                logger.info("%-28s -> %s", symbol.name, out.name)
            return results
        finally:
            if self.lifecycle.phase == "PASE":
                try:
                    self.lifecycle.finish_pase_query()
                except Exception:
                    logger.exception("PASE query cleanup failed")
