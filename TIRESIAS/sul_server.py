import os
import socket
import sys
import time
import logging
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from mapper.lifecycle        import LifecycleManager
from mapper.parameter_store  import ParameterStore
from mapper.context_manager  import ContextManager
from mapper.mapper           import Mapper, HarnessError
from mapper.query_executor   import HAPPY_PATH
from learner.alphabet        import InputSymbol, OutputSymbol

from PASE.alphabet import PaseInputSymbol, PaseOutputSymbol
from PASE.mapper    import PaseMapper

from COMMISSIONING.alphabet import CommInputSymbol
from COMMISSIONING.mapper   import CommMapper

from CASE.alphabet import CaseInputSymbol
from CASE.mapper    import CaseMapper

_MAPPER_LOG = getattr(logging, os.environ.get("MAPPER_LOG_LEVEL", "WARNING").upper(), logging.WARNING)
logging.getLogger("mapper.lifecycle").setLevel(_MAPPER_LOG)
logging.getLogger("mapper.context_manager").setLevel(_MAPPER_LOG)
logging.getLogger("mapper.mapper").setLevel(_MAPPER_LOG)
logging.getLogger("mapper.parameter_store").setLevel(_MAPPER_LOG)
logging.getLogger("PASE.mapper").setLevel(_MAPPER_LOG)
logging.getLogger("COMMISSIONING.mapper").setLevel(_MAPPER_LOG)
logging.getLogger("CASE.mapper").setLevel(_MAPPER_LOG)

logger = logging.getLogger(__name__)

HOST = "127.0.0.1"
PORT = 7777

MAX_HARNESS_RETRIES = 3

LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")


def _setup_logging(phase: str) -> str:
    os.makedirs(LOG_DIR, exist_ok=True)
    wrapped = os.environ.get("MATTERDIFF_LOG_FILE")
    path = wrapped or os.path.join(LOG_DIR, f"{phase.lower()}.log")

    fmt = logging.Formatter("%(asctime)s %(message)s")
    root = logging.getLogger()

    root.setLevel(logging.DEBUG if os.environ.get("MATTERDIFF_VERBOSE") else logging.INFO)

    handlers = [logging.FileHandler(path, mode="a" if wrapped else "w")]
    if not wrapped:
        handlers.append(logging.StreamHandler(sys.stdout))
    for h in handlers:
        h.setFormatter(fmt)
        root.addHandler(h)
    return path

_ERROR_OUTPUTS = {OutputSymbol.SESSION_ERROR, OutputSymbol.TIMEOUT,
                  OutputSymbol.AUTH_FAILED, OutputSymbol.INVALID_STATE}

_PREFIX_SETTLE      = float(os.environ.get("PREFIX_SETTLE", "5"))
_POST_COMMIT_SETTLE = float(os.environ.get("POST_COMMIT_SETTLE", "20"))
_SETTLE_AFTER = {"COMM_ADD_NOC", "COMM_WRITE_ACL_SELF", "COMM_ADD_TRUSTED_ROOT_CERT"}
_UNHEALTHY_CEILING = int(os.environ.get("UNHEALTHY_CEILING", "1200"))
_UNHEALTHY_POLL    = int(os.environ.get("UNHEALTHY_POLL", "30"))

_COMM_RESET_PREFIX = HAPPY_PATH[:HAPPY_PATH.index(InputSymbol.PASE_PAKE3) + 1]
_CASE_RESET_PREFIX = HAPPY_PATH[:HAPPY_PATH.index(InputSymbol.CASE_START_SESSION) + 1]


class UnifiedSULServer:
    def __init__(self, lifecycle: LifecycleManager, store: ParameterStore,
                 phase: str, chip_tool_path: str):
        self.lifecycle      = lifecycle
        self.store          = store
        self.phase          = phase.upper()
        self.chip_tool      = chip_tool_path

        self.pase_mapper = None
        self.comm_mapper = None
        self.case_mapper = None

        self._query_count   = 0
        self._step_count    = 0
        self._query_type    = "MQ"
        self._prefix_failed = False

        self._type_counts   = {"MQ": 0, "EQ": 0}

        self._word           = []
        self._nocache        = False
        self._replays        = 0
        self._harness_dead   = False
        self._replay_total   = 0
        self._pase_query_active = False

        self._query_start_ts    = 0.0
        self._anchor_elapsed_s  = 0.0
        self._query_step_total_s = 0.0

    def _anchor(self) -> bool:
        max_attempts = 5
        for attempt in range(1, max_attempts + 1):
            self.lifecycle.reset()
            self.store.reset()
            ctx  = ContextManager()
            base = Mapper(self.store, self.lifecycle.get_chiptool_proc(), ctx)

            logger.debug("[%s #%04d] RESET attempt %d/%d phase=%s",
                        self._query_type, self._query_count, attempt, max_attempts, self.phase)

            try:
                success = self._run_prefix(base)
            except HarnessError as e:
                logger.warning("[%s #%04d] harness died during prefix: %s",
                               self._query_type, self._query_count, e)
                continue
            if success:
                logger.debug("[%s #%04d] PREFIX OK (attempt %d)",
                            self._query_type, self._query_count, attempt)
                return True
        return False

    def _reset(self, query_type: str = "MQ"):
        self._dev_state = "IDLE"

        self._prefix_failed = False
        self._query_count  += 1
        self._step_count    = 0
        self._query_type    = query_type
        self._type_counts[query_type] = self._type_counts.get(query_type, 0) + 1
        self._query_start_ts     = time.time()
        self._query_step_total_s = 0.0
        self._word               = []
        self._nocache            = False
        self._replays            = 0
        self._harness_dead       = False

        if self.phase == "PASE":
            self._pase_query_active = True
        if self._anchor():
            self._anchor_elapsed_s = time.time() - self._query_start_ts
            logger.debug("[%s #%04d] anchored (%.1fs)",
                        self._query_type, self._query_count, self._anchor_elapsed_s)
            return

        self._anchor_elapsed_s = time.time() - self._query_start_ts
        deadline, reason = time.time() + _UNHEALTHY_CEILING, "unknown"
        while time.time() < deadline:
            ok, reason = self.lifecycle.device_ready()
            if ok:
                logger.warning("[%s #%04d] device healthy again (%s) -- retrying prefix",
                               self._query_type, self._query_count, reason)
                return self._reset(query_type)
            logger.warning("[%s #%04d] device NOT ready: %s -- waiting %ds",
                           self._query_type, self._query_count, reason, _UNHEALTHY_POLL)
            time.sleep(_UNHEALTHY_POLL)
        raise HarnessError(
            f"device unusable for {_UNHEALTHY_CEILING}s ({reason}). Refusing to answer "
            f"with environmental noise -- that would poison the learner cache. "
            f"Power-cycle the device and rerun; cache/ is intact.")

    def _track_dev_state(self, symbol_name: str):
        st = getattr(self, "_dev_state", "IDLE")
        if symbol_name == "PASE_PBKDF_SENT":   st = "W1"
        elif symbol_name == "PASE_PAKE1_SENT": st = "W3"
        elif symbol_name == "PASE_COMPLETE":   st = "SESS"
        elif symbol_name == "SESSION_ERROR":   st = st if st == "SESS" else "IDLE"
        self._dev_state = st

    def _settle_after(self, sym):
        name = getattr(sym, "name", str(sym))
        d = _POST_COMMIT_SETTLE if name in _SETTLE_AFTER else _PREFIX_SETTLE
        if d > 0:
            time.sleep(d)

    def _run_prefix(self, base: Mapper) -> bool:
        if self.phase == "PASE":
            self.pase_mapper = PaseMapper(self.store, base)
            out = self.pase_mapper.execute(PaseInputSymbol.PASE_START)
            self._track_dev_state(out.name)
            return out == PaseOutputSymbol.PASE_SESSION_STARTED

        if self.phase == "COMMISSIONING":
            for sym in _COMM_RESET_PREFIX:
                out = base.execute(sym)
                self._settle_after(sym)
                if out in _ERROR_OUTPUTS or (sym == InputSymbol.PASE_PAKE3 and out != OutputSymbol.PASE_COMPLETE):
                    logger.warning("[%s #%04d] COMM prefix failed at %s -> %s",
                                   self._query_type, self._query_count, sym.name, out.name)
                    return False
            self.comm_mapper = CommMapper(self.store, base, self.lifecycle)
            return True

        if self.phase == "CASE":
            for sym in _CASE_RESET_PREFIX:
                out = base.execute(sym)
                self._settle_after(sym)
                if (out in _ERROR_OUTPUTS
                        or (sym == InputSymbol.COMM_ADD_NOC and out != OutputSymbol.COMM_NOC_INSTALLED)
                        or (sym == InputSymbol.COMM_WRITE_ACL_SELF and out != OutputSymbol.COMM_ACL_WRITTEN)
                         or (sym == InputSymbol.CASE_START_SESSION and out != OutputSymbol.CASE_SESSION_STARTED)):
                    logger.warning("[%s #%04d] CASE prefix failed at %s -> %s",
                                   self._query_type, self._query_count, sym.name, out.name)
                    return False
            self.case_mapper = CaseMapper(self.store, base)
            return True

        raise ValueError(f"Unknown phase: {self.phase}")

    def _error_token(self) -> str:
        return "SESSION_ERROR"

    def _step(self, symbol_name: str) -> str:
        if self._harness_dead:
            self._step_count += 1
            token = self._error_token()
            self._word.append((symbol_name, token))
            logger.debug("[%s #%04d] step %02d  %-28s -> %s (harness-dead)",
                        self._query_type, self._query_count, self._step_count,
                        symbol_name, token)
            return token

        if self._prefix_failed:
            self._step_count += 1
            token = self._error_token()
            logger.debug("[%s #%04d] step %02d  %-28s -> %s (prefix-failed)",
                        self._query_type, self._query_count, self._step_count,
                        symbol_name, token)
            return token

        t0 = time.time()
        try:
            token = self._execute_symbol(symbol_name)
        except KeyError:
            logger.warning("Unknown symbol for phase %s: %s", self.phase, symbol_name)
            return self._error_token()
        except HarnessError as e:
            logger.warning("[%s #%04d] step %02d  %-28s -- HARNESS DIED (%s), replaying query",
                           self._query_type, self._query_count,
                           self._step_count + 1, symbol_name, e)
            token = self._replay_query(symbol_name)
        dt = time.time() - t0

        self._step_count += 1
        self._query_step_total_s += dt
        self._word.append((symbol_name, token))
        logger.debug("[%s #%04d] step %02d  %-28s -> %-24s (%.1fs)",
                    self._query_type, self._query_count,
                    self._step_count, symbol_name, token, dt)
        return token

    def _execute_symbol(self, symbol_name: str) -> str:
        if self.phase == "PASE":
            out = self.pase_mapper.execute(PaseInputSymbol[symbol_name]).name
            self._track_dev_state(out)
            return out
        if self.phase == "COMMISSIONING":
            return self.comm_mapper.execute(CommInputSymbol[symbol_name]).name
        if self.phase == "CASE":
            return self.case_mapper.execute(CaseInputSymbol[symbol_name]).name
        raise ValueError(f"Unknown phase: {self.phase}")

    def _replay_query(self, symbol_name: str) -> str:
        same_symbol_failures = 0
        for attempt in range(1, MAX_HARNESS_RETRIES + 1):
            self._replays += 1
            self._replay_total += 1
            logger.debug("[%s #%04d] REPLAY %d/%d: re-anchor + %d prior step(s)",
                        self._query_type, self._query_count, attempt,
                        MAX_HARNESS_RETRIES, len(self._word))
            if not self._anchor():
                logger.warning("[%s #%04d] REPLAY %d: re-anchor failed",
                               self._query_type, self._query_count, attempt)
                continue

            crashed = False
            for prior_name, prior_token in self._word:
                try:
                    tok = self._execute_symbol(prior_name)
                except HarnessError:
                    crashed = True
                    break
                if tok != prior_token:
                    logger.error("[%s #%04d] REPLAY divergence at %s: was %s, now %s "
                                 "-- query marked non-cacheable",
                                 self._query_type, self._query_count,
                                 prior_name, prior_token, tok)
                    self._nocache = True
            if crashed:
                continue

            try:
                return self._execute_symbol(symbol_name)
            except HarnessError:
                same_symbol_failures += 1
                logger.warning("[%s #%04d] REPLAY %d: crashed again on %s (%d in a row)",
                               self._query_type, self._query_count, attempt,
                               symbol_name, same_symbol_failures)
                if same_symbol_failures >= 2:
                    logger.error("[%s #%04d] REPLAY: %s fails deterministically "
                                 "-- giving up early, query marked non-cacheable",
                                 self._query_type, self._query_count, symbol_name)
                    break
                continue

        logger.error("[%s #%04d] REPLAY gave up after %d attempt(s) on %s "
                     "-- query marked non-cacheable",
                     self._query_type, self._query_count, attempt, symbol_name)
        self._nocache      = True
        self._harness_dead = True
        return self._error_token()

    def _finish_pase_query(self):
        if self.phase != "PASE" or not self._pase_query_active:
            return
        self._pase_query_active = False
        try:
            self.lifecycle.finish_pase_query()
        except Exception:
            logger.exception("PASE query cleanup failed")

    def handle(self, conn: socket.socket):
        f = conn.makefile("rw", buffering=1)
        try:
            for line in f:
                msg = line.strip()
                if not msg:
                    continue
                if msg.startswith("RESET"):
                    qtype = msg.split(":")[1] if ":" in msg else "MQ"
                    self._reset(qtype)
                    f.write("OK\n")
                    f.flush()
                elif msg == "DONE":
                    self._finish_pase_query()
                    total_s = time.time() - self._query_start_ts
                    logger.debug("[%s #%04d] DONE (total %.1fs = anchor %.1fs + %d steps %.1fs)"
                                " [running: MQ %d / EQ %d]",
                                self._query_type, self._query_count, total_s,
                                self._anchor_elapsed_s, self._step_count, self._query_step_total_s,
                                self._type_counts["MQ"], self._type_counts["EQ"])
                    f.write("OK\n")
                    f.flush()
                elif msg.startswith("STEP:"):
                    result = self._step(msg[5:])
                    f.write(result + "\n")
                    f.flush()
                else:
                    f.write("ERROR\n")
                    f.flush()
        except Exception:
            logger.exception("Error handling connection")
        finally:
            self._finish_pase_query()
            conn.close()

    def serve(self):
        self.lifecycle.start()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(1)
        logger.info("Unified SUL server listening on %s:%d phase=%s", HOST, PORT, self.phase)
        try:
            while True:
                conn, addr = srv.accept()
                logger.info("Learner connected from %s", str(addr))
                self.handle(conn)
        except KeyboardInterrupt:
            logger.info("Server shutting down")
        finally:
            logger.info("SUMMARY phase=%s device-touching queries: MQ %d / EQ %d (total %d) "
                        "| session interruptions recovered by replay: %d",
                        self.phase, self._type_counts["MQ"], self._type_counts["EQ"],
                        self._query_count, self._replay_total)
            self.lifecycle.stop()
            srv.close()


def main():
    PHASE = os.environ.get("PHASE", "COMMISSIONING")
    log_path = _setup_logging(PHASE)
    logger.info("Logging to %s", log_path)

    CHIP_TOOL = os.environ.get(
        "CHIP_TOOL",
        os.path.expanduser("~/MATTER/connectedhomeip/out/linux-x64-chip-tool/chip-tool"))

    DEVICE_IP   = os.environ.get("DEVICE_IP", "10.60.241.144")
    PASSCODE    = int(os.environ.get("PASSCODE", "90460921"))
    BETA_DIR    = os.environ.get("BETA_DIR", "/tmp/openwindow_tapo")
    pase_private_storage = None
    if PHASE.upper() == "PASE" and "STORAGE_DIR" not in os.environ:
        pase_private_storage = tempfile.mkdtemp(prefix="matterdiff_pase_alpha_")
    default_storage = (os.path.join(os.path.dirname(os.path.abspath(__file__)), "alpha_native")
                       if PHASE.upper() == "CASE" else pase_private_storage or "/tmp")
    STORAGE_DIR = os.environ.get("STORAGE_DIR", default_storage)
    if PHASE.upper() in ("CASE", "PASE") and os.path.abspath(STORAGE_DIR) == os.path.abspath(BETA_DIR):
        raise ValueError(f"{PHASE.upper()} alpha and beta storage directories must be different")
    store = ParameterStore(node_id=1, pin=PASSCODE, ip=DEVICE_IP, port=5540,
                           chip_tool_path=CHIP_TOOL,
                           storage_dir=STORAGE_DIR if PHASE.upper() == "CASE" else None)
    lifecycle = LifecycleManager(chip_tool_bin=CHIP_TOOL,
                                 device_ip=DEVICE_IP,
                                 beta_dir=BETA_DIR, storage_dir=STORAGE_DIR,
                                 passcode=str(PASSCODE), phase=PHASE,
                                 window_disc="2408" if PHASE.upper() == "PASE" else "2422")
    lifecycle.store = store
    lifecycle.beta_name = os.environ.get("BETA_NAME", "beta")
    lifecycle.pase_private_storage_dir = pase_private_storage

    UnifiedSULServer(lifecycle, store, phase=PHASE, chip_tool_path=CHIP_TOOL).serve()


if __name__ == "__main__":
    main()
