import subprocess
import re
import pathlib
import time
import os
import pty
import signal
import logging
import shutil

logger = logging.getLogger(__name__)

CHIPTOOL_READY_DELAY = 3
DEVICE_PORT          = 5540
_PASE_ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
_PASE_PROMPT = re.compile(r'(?:^|[\r\n])(?:\x1b\[[0-?]*[ -/]*[@-~])*>>> ')


class BetaTransportError(RuntimeError):
    pass


def beta_session_unavailable(raw):
    return bool(re.search(
        r'CHIP Error 0x00000032\b|CHIP_ERROR_TIMEOUT|'
        r'Time out! failed to receive|session not found|'
        r'no operational session|secure session.*(?:expired|defunct)', raw, re.I))


class _PaseBeta:
    def __init__(self, chip_tool, storage_dir, name):
        import pexpect
        self.pexpect = pexpect
        self.name = name
        self.proc = pexpect.spawn(chip_tool, [
            'interactive', 'start', '--storage-directory', storage_dir,
            '--commissioner-name', name, '--advertise-operational', '0',
        ], encoding='utf-8', codec_errors='replace', timeout=45, echo=False)
        self.proc.delaybeforesend = 0
        try:
            self.proc.expect(_PASE_PROMPT)
        except BaseException:
            self.proc.close(force=True)
            raise

    def command(self, args):
        words = [*map(str, args), '--commissioner-name', self.name]
        if any(re.search(r'\s', word) for word in words):
            raise ValueError('whitespace_in_beta_command_token')
        command = ' '.join(words)
        self.proc.sendline(command)
        self.proc.expect_exact('Command: ' + command)
        self.proc.expect(_PASE_PROMPT)
        return _PASE_ANSI.sub('', self.proc.before)

    def close(self):
        if self.proc.isalive():
            try:
                self.proc.sendline('quit')
                self.proc.expect(self.pexpect.EOF, timeout=5)
            except (self.pexpect.ExceptionPexpect, OSError):
                pass
        self.proc.close(force=True)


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
        self._pase_beta = None

    def start(self):
        if self.phase == "PASE":
            return
        self._clear_test_storage()
        self._seed_ca()
        self._with_beta_cleanup(self.revoke_commissioning_window)
        self._open_window()
        self._start_chiptool()

    def reset(self):
        if self.phase == "PASE":
            self._stop_chiptool()
            self._pase_revoke()
            self._clear_pase_storage()
            self._pase_open_window()
            self._start_chiptool()
            return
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


        self._with_beta_cleanup(self.revoke_commissioning_window)
        self._open_window()
        self._start_chiptool()

    def restart_chiptool_only(self):
        self._stop_chiptool()
        self._start_chiptool()

    def _with_beta_cleanup(self, operation, *args, **kwargs):
        previous = getattr(self, "_beta_cleanup_active", False)
        self._beta_cleanup_active = True
        try:
            return operation(*args, **kwargs)
        finally:
            self._beta_cleanup_active = previous

    def _pase_beta_command(self, *args):
        if not self.beta_dir:
            raise BetaTransportError("beta_dir is required")
        try:
            if self._pase_beta is None:
                self._pase_beta = _PaseBeta(
                    self.chip_tool, self.beta_dir, getattr(self, "beta_name", "beta"))
            raw = self._pase_beta.command(args)
        except Exception as exc:
            if self._pase_beta is not None:
                self._pase_beta.close()
                self._pase_beta = None
            if isinstance(exc, ValueError):
                raise
            raise BetaTransportError("beta_transport_failed") from exc
        if beta_session_unavailable(raw):
            self._pase_beta.close()
            self._pase_beta = None
            raise BetaTransportError("beta_session_unavailable")
        return raw

    def _pase_revoke(self):
        node_id = self.store.node_id if self.store is not None else 1
        raw = self._pase_beta_command(
            "administratorcommissioning", "revoke-commissioning", str(node_id), "0",
            "--timedInteractionTimeoutMs", "5000")
        match = re.search(
            r"Received Command Response Status for Endpoint=0 "
            r"Cluster=0x0000_003C Command=0x0000_0002 Status=0x([0-9a-f]+)", raw, re.I)
        accepted = bool(match and int(match.group(1), 16) == 0)
        no_window = "0x00000604" in raw.lower() or "cluster-specific error: 0x04" in raw.lower()
        if not accepted and not no_window:
            raise RuntimeError("beta_revoke_window_failed")

    def _pase_open_window(self):
        node_id = self.store.node_id if self.store is not None else 1
        raw = self._pase_beta_command(
            "pairing", "open-commissioning-window", str(node_id), "0",
            self.window_timeout, "1000", self.window_disc)
        opened = "Successfully opened pairing window on the device" in raw
        already_open = any(x in raw.lower() for x in
                           ("cluster-specific error: 0x02", "0x00000602"))
        if not opened and not already_open:
            raise RuntimeError("beta_open_window_failed")

    def _clear_pase_storage(self):
        if not self.storage_dir:
            return
        directory = pathlib.Path(self.storage_dir)
        directory.mkdir(parents=True, exist_ok=True)
        for pattern in ("chip_tool_config*.ini", "chip_tool_kvs", "device_csr.bin"):
            for item in directory.glob(pattern):
                if item.is_file():
                    item.unlink()

    def finish_pase_query(self):
        if self.phase != "PASE":
            return
        try:
            try:
                self._pase_revoke()
            except BetaTransportError:
                self._pase_revoke()
        finally:
            self._stop_chiptool()

    def _beta(self, *args, timeout=60):
        if not self.beta_dir:
            return ""
        if self.phase == "PASE":
            return self._pase_beta_command(*args)
        recovery = getattr(self, "_beta_cleanup_active", False)
        argv = [self.chip_tool, *map(str, args), "--commissioner-name",
                getattr(self, "beta_name", "beta"), "--storage-directory", self.beta_dir]
        try:
            for attempt in range(2 if recovery else 1):
                try:
                    response = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
                    raw = (response.stdout or "") + (response.stderr or "")
                except subprocess.TimeoutExpired as exc:
                    def captured(value):
                        return value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
                    raw = captured(exc.stdout) + captured(exc.stderr) + "\nCHIP_ERROR_TIMEOUT\n"
                if not recovery or not beta_session_unavailable(raw):
                    return raw
                if attempt == 0:
                    logger.warning("beta transport failed; retrying once with the same storage")
                else:
                    raise BetaTransportError("beta_transport_failed_after_reconnect")
        except Exception as e:
            if recovery:
                raise
            logger.warning("beta cmd %s failed: %s", args[:2], e)
            return ""
        raise AssertionError("unreachable")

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

    def revoke_commissioning_window(self, timed_ms: int = 5000, reconnect: bool = False):
        if reconnect:
            try:
                return self._with_beta_cleanup(self.revoke_commissioning_window, timed_ms=timed_ms)
            except BetaTransportError:
                logger.warning("beta revoke unavailable after one fresh-process retry")
                return False, None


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
        return self._with_beta_cleanup(self._cleanup_fabrics_impl, max_passes)

    def _cleanup_targets(self, live, beta_idx):
        if beta_idx not in live:
            raise RuntimeError("cleanup_beta_fabric_missing")
        return [index for index in live if index != beta_idx]

    def _cleanup_fabrics_impl(self, max_passes: int = 4):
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
            targets = self._cleanup_targets(live, beta_idx)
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
            still = self._cleanup_targets(now or [], beta_idx)
            logger.info("cleanup pass %d: removed %d, remaining non-anchor %s",
                        attempt, len(targets) - len(still), still)

        remaining = self._beta_fabric_indices()
        left = self._cleanup_targets(remaining or [], beta_idx)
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
        if self._pase_beta is not None:
            self._pase_beta.close()
            self._pase_beta = None
        private_dir = getattr(self, "pase_private_storage_dir", None)
        if private_dir:
            shutil.rmtree(private_dir)

    def _start_chiptool(self):
        master_fd, slave_fd = pty.openpty()
        cmd = [self.chip_tool, "interactive", "start", "--trace_decode",
               "1" if self.phase == "PASE" else "0"]
        if self.storage_dir:
            cmd += ["--storage-directory", self.storage_dir]
        if self.phase == "PASE":
            cmd += ["--advertise-operational", "0"]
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
        proc = self.chiptool_proc
        if proc and self.phase == "PASE":
            try:
                if proc.poll() is None:
                    try:
                        proc.stdin.write("quit\n")
                        proc.stdin.flush()
                        proc.wait(timeout=3)
                    except (OSError, subprocess.TimeoutExpired):
                        if proc.poll() is None:
                            os.killpg(proc.pid, signal.SIGTERM)
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            os.killpg(proc.pid, signal.SIGKILL)
                            proc.wait(timeout=3)
            finally:
                for stream in (proc.stdin, proc.stdout):
                    try:
                        stream.close()
                    except OSError:
                        pass
                self.chiptool_proc = None
            return
        if proc and proc.poll() is None:
            try:
                proc.stdin.write("exit\n")
                proc.stdin.flush()
                proc.wait(timeout=5)
            except Exception:
                pass
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except Exception:
                pass
        self.chiptool_proc = None
