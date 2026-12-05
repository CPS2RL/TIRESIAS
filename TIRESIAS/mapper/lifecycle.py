import subprocess
import re
import pathlib
import time
import os
import pty
import signal
import logging

logger = logging.getLogger(__name__)

CHIPTOOL_READY_DELAY = 3
DEVICE_PORT          = 5540


class _ChipToolHandle:
    def __init__(self, popen_proc: subprocess.Popen, master_fd: int):
        self._popen = popen_proc
        self.stdin  = popen_proc.stdin
        self.stdout = os.fdopen(master_fd, "r", buffering=1, errors="replace")

    @property
    def pid(self):
        return self._popen.pid

    def poll(self):
        return self._popen.poll()

    def wait(self, timeout=None):
        return self._popen.wait(timeout=timeout)


class LifecycleManager:
    def __init__(self, chip_tool_bin: str, device_ip: str = "::1",
                 beta_dir: str = None,
                 storage_dir: str = None, passcode: str = None,
                 window_timeout: str = "900", window_disc: str = "2422",
                 phase: str = "COMMISSIONING"):
        self.beta_dir       = beta_dir
        self.storage_dir    = storage_dir
        self.passcode       = passcode
        self.window_timeout = window_timeout
        self.window_disc    = window_disc
        self.phase          = (phase or "COMMISSIONING").upper()
        self.store          = None
        self.chip_tool     = chip_tool_bin
        self.device_ip     = device_ip
        self.chiptool_proc = None

    def start(self):
        self._clear_test_storage()
        self._seed_ca()
        self.revoke_commissioning_window()
        self._open_window()
        self._start_chiptool()

    def reset(self):
        if self.phase == "CASE":
            self._cleanup_fabrics()
            self._alpha_disarm_failsafe()
            self._stop_chiptool()
        else:
            self._alpha_disarm_failsafe()
            self._stop_chiptool()
            self._cleanup_fabrics()
        self._clear_test_storage()
        self._seed_ca()
        self.revoke_commissioning_window()
        self._open_window()
        self._start_chiptool()

    def restart_chiptool_only(self):
        self._stop_chiptool()
        self._start_chiptool()

    def _beta(self, *args, timeout=60):
        if not self.beta_dir:
            return ""
        try:
            r = subprocess.run(
                [self.chip_tool, *args, "--commissioner-name", "beta",
                 "--storage-directory", self.beta_dir],
                capture_output=True, text=True, timeout=timeout)
            return r.stdout + r.stderr
        except Exception as e:
            logger.warning("beta cmd %s failed: %s", args[:2], e)
            return ""

    def _beta_int(self, attr, tries: int = 3, delay: float = 5.0):
        key = "CommissionedFabrics" if attr == "commissioned-fabrics" else "CurrentFabricIndex"
        for i in range(tries):
            m = re.search(rf"{key}:\s*(\d+)",
                          self._beta("operationalcredentials", "read", attr, "1", "0"))
            if m:
                return int(m.group(1))
            if i < tries - 1:
                logger.debug("beta read %s failed (%d/%d) -- retrying", attr, i + 1, tries)
                time.sleep(delay)
        return None

    def _beta_index(self):
        if getattr(self, "_cached_beta_idx", None):
            return self._cached_beta_idx
        idx = self._beta_int("current-fabric-index")
        if idx:
            self._cached_beta_idx = idx
            logger.info("beta anchor fabric index = %d (cached for this run)", idx)
        return idx

    def revoke_commissioning_window(self, timed_ms: int = 5000):
        if not self.beta_dir:
            return False, None
        self._beta("administratorcommissioning", "revoke-commissioning", "1", "0",
                   "--timedInteractionTimeoutMs", str(timed_ms), timeout=90)
        ws = self._beta_window_status()
        return (ws == 0), ws

    def _beta_window_status(self):
        m = re.search(r"WindowStatus:\s*(\d+)",
                      self._beta("administratorcommissioning", "read", "window-status", "1", "0"))
        return int(m.group(1)) if m else None

    def _beta_fabric_indices(self):
        for i in range(3):
            out = self._beta("operationalcredentials", "read", "fabrics", "1", "0",
                             "--fabric-filtered", "false")
            if "Fabrics:" in out:
                return sorted({int(m) for m in re.findall(r"FabricIndex:\s*(\d+)", out)})
            if i < 2:
                logger.debug("beta fabrics read failed (%d/3) -- retrying", i + 1)
                time.sleep(5)
        return None

    def _open_window(self):
        if not self.beta_dir:
            raise RuntimeError("beta_dir is required")
        for attempt in range(1, 6):
            out = self._beta("pairing", "open-commissioning-window", "1", "0",
                             self.window_timeout, "1000", self.window_disc, timeout=90).lower()
            if "opened pairing window" in out:
                logger.info("✓ BCM window opened via beta anchor (passcode fixed)")
                return True
            ws = self._beta_window_status()
            if ws:
                logger.info("• window already open (WindowStatus=%s) -- reusing", ws)
                return True
            logger.warning("open-window refused, WindowStatus=%s (attempt %d/5). Usually a "
                           "fail-safe left armed by a previous query whose owner died.", ws, attempt)
            time.sleep(15)
        logger.error("✗ could not open a commissioning window")
        return False

    def device_ready(self):
        fabrics = self._beta_int("commissioned-fabrics")
        if fabrics is None:
            return False, "device unreachable via beta (operational discovery failed)"
        ws = self._beta_window_status()
        if ws:
            return True, f"ready (fabrics={fabrics}, WindowStatus={ws})"
        m = re.search(r"errorCode:\s*(\d+)",
                      self._beta("generalcommissioning", "arm-fail-safe", "0", "0", "1", "0"))
        if m and int(m.group(1)) == 4:
            return False, ("fail-safe armed by a previous query whose owner is gone "
                           "(errorCode 4) -- must self-expire")
        return False, f"no commissioning window open (WindowStatus={ws})"

    def _seed_ca(self):
        if not self.storage_dir:
            return
        os.makedirs(self.storage_dir, exist_ok=True)
        cfg_path = os.path.join(self.storage_dir, "chip_tool_config.alpha.ini")
        proc = subprocess.Popen([self.chip_tool, "onoff", "read", "on-off", "9999", "1",
                                 "--storage-directory", self.storage_dir],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 12
        while time.time() < deadline:
            try:
                if sum(1 for l in open(cfg_path) if l.startswith("Example")) >= 4:
                    break
            except OSError:
                pass
            time.sleep(0.2)
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        cfg = os.path.join(self.storage_dir, "chip_tool_config.alpha.ini")
        try:
            n = sum(1 for l in open(cfg) if l.startswith("Example"))
        except OSError:
            n = 0
        fabs = self._local_fabrics()
        logger.info("✓ alpha CA seeded into %s (%d keys, local fabrics=%s)",
                    self.storage_dir, n, fabs)

    def _local_fabrics(self):
        try:
            ini = pathlib.Path(self.storage_dir) / "chip_tool_config.ini"
            return sorted({int(m) for m in re.findall(r"^f/(\d+)/r=", ini.read_text(), re.M)})
        except OSError:
            return []

    def _clear_test_storage(self):
        if not self.storage_dir:
            return
        for pat in ("chip_tool_config*.ini", "chip_tool_kvs", "device_csr.bin"):
            subprocess.run(f"rm -f {self.storage_dir}/{pat}", shell=True)
        subprocess.run("rm -f /tmp/device_csr.bin", shell=True)

    def _alpha_disarm_failsafe(self):
        if not (self.chiptool_proc and self.passcode):
            return
        try:
            self.chiptool_proc.stdin.write(
                f"pase send-arm-failsafe 1 {self.passcode} {self.device_ip} {DEVICE_PORT} 0 0\n")
            self.chiptool_proc.stdin.flush()
            time.sleep(3)
            logger.info("alpha disarm-failsafe sent over its own PASE session")
        except Exception as e:
            logger.warning("alpha disarm failed (ignored): %s", e)

    def _cleanup_fabrics(self, max_passes: int = 4):
        if not self.beta_dir:
            return True
        time.sleep(5)
        beta_idx = self._beta_index()
        if beta_idx is None:
            logger.error("cleanup: cannot establish beta's index after retries -- "
                         "SKIPPING (protecting anchor). Fabrics will accumulate.")
            return False

        for attempt in range(1, max_passes + 1):
            live = self._beta_fabric_indices()
            if live is None:
                logger.warning("cleanup pass %d/%d: Fabrics read failed -- settling 10s",
                               attempt, max_passes)
                time.sleep(10)
                continue
            targets = [i for i in live if i != beta_idx]
            if not targets:
                logger.info("cleanup: only the beta anchor (idx %d) remains", beta_idx)
                return True
            logger.info("cleanup pass %d/%d: removing %s (keeping anchor %d)",
                        attempt, max_passes, targets, beta_idx)
            for idx in targets:
                out = self._beta("operationalcredentials", "remove-fabric",
                                 str(idx), "1", "0", timeout=90).lower()
                if "invalidfabricindex" in out:
                    continue
                if "statuscode: 0" not in out:
                    logger.warning("cleanup: fabric %d not removed -- retrying next pass", idx)
                time.sleep(1.5)
            time.sleep(2)
            now = self._beta_fabric_indices()
            still = [i for i in (now or []) if i != beta_idx]
            logger.info("cleanup pass %d: removed %d, remaining non-anchor %s",
                        attempt, len(targets) - len(still), still)

        remaining = self._beta_fabric_indices()
        left = [i for i in (remaining or []) if i != beta_idx]
        if left:
            logger.error("cleanup: FAILED to remove %s after %d passes. The fabric table "
                         "will fill and alpha's re-commissioning will hit kTableFull.",
                         left, max_passes)
            return False
        return True

    def get_chiptool_proc(self):
        return self.chiptool_proc

    def stop(self):
        self._stop_chiptool()

    def _start_chiptool(self):
        master_fd, slave_fd = pty.openpty()
        cmd = [self.chip_tool, "interactive", "start", "--trace_decode", "0"]
        if self.storage_dir:
            cmd += ["--storage-directory", self.storage_dir]
        popen_proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=slave_fd,
            stderr=slave_fd,
            text=True,
            preexec_fn=os.setsid
        )
        os.close(slave_fd)
        self.chiptool_proc = _ChipToolHandle(popen_proc, master_fd)
        time.sleep(CHIPTOOL_READY_DELAY)
        logger.info("chip-tool ready.")

    def _stop_chiptool(self):
        if self.chiptool_proc and self.chiptool_proc.poll() is None:
            try:
                self.chiptool_proc.stdin.write("exit\n")
                self.chiptool_proc.stdin.flush()
                self.chiptool_proc.wait(timeout=5)
            except Exception:
                pass
            try:
                os.killpg(os.getpgid(self.chiptool_proc.pid), signal.SIGTERM)
            except Exception:
                pass
        self.chiptool_proc = None
