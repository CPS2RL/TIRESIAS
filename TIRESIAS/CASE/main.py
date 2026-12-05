import os
import sys
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mapper.lifecycle       import LifecycleManager
from mapper.parameter_store import ParameterStore
from CASE.query_executor    import CaseQueryExecutor
from CASE.alphabet          import CaseInputSymbol

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("CASE.main")

CHIP_TOOL = os.environ.get(
    "CHIP_TOOL",
    os.path.expanduser("~/MATTER/connectedhomeip/out/linux-x64-chip-tool/chip-tool"))

NODE_ID = 1
PIN     = 20202021
IP      = "10.60.240.116"
PORT    = 5540

I = CaseInputSymbol

HAPPY_SEQUENCE = [
    I.CASE_SEND_SIGMA1,
    I.CASE_SEND_SIGMA3,
    I.CASE_SEND_COMMISSIONING_COMPLETE,
]


def check_binaries():
    ok = True
    for path, name in [(CHIP_TOOL, "CHIP_TOOL")]:
        if not os.path.exists(path):
            logger.error("Binary not found: %s = %s", name, path)
            ok = False
    return ok


def main():
    if not check_binaries():
        sys.exit(1)

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    beta_dir = os.environ.get("BETA_DIR", "/tmp/openwindow_tapo")
    storage_dir = os.environ.get("STORAGE_DIR", os.path.join(root, "alpha_native"))
    if os.path.abspath(storage_dir) == os.path.abspath(beta_dir):
        raise ValueError("CASE alpha and beta storage directories must be different")
    store = ParameterStore(node_id=NODE_ID, pin=PIN, ip=IP, port=PORT,
                           chip_tool_path=CHIP_TOOL, storage_dir=storage_dir)
    lifecycle = LifecycleManager(chip_tool_bin=CHIP_TOOL, device_ip=IP,
                                 beta_dir=beta_dir, storage_dir=storage_dir,
                                 passcode=str(PIN), phase="CASE")
    lifecycle.store = store
    lifecycle.beta_name = os.environ.get("BETA_NAME", "beta")
    executor = CaseQueryExecutor(lifecycle=lifecycle, store=store)

    try:
        prefix_outputs, results = executor.run(HAPPY_SEQUENCE)
    except Exception:
        logger.exception("Fatal error during F-CASE run")
        lifecycle.stop()
        sys.exit(1)

    print("\n" + "=" * 65)
    print("F-CASE RUN RESULT")
    print("=" * 65)
    print(f"PASE+COMM prefix: {len(prefix_outputs)} steps, "
          f"final={prefix_outputs[-1].name if prefix_outputs else 'N/A'}")
    print(f"\n{'CASE SYMBOL':<32} OUTPUT")
    print("-" * 65)
    ok_names = {"CASE_SESSION_STARTED", "CASE_SIGMA1_SENT", "CASE_ESTABLISHED",
                "CASE_COMMISSIONING_COMPLETE"}
    ok = True
    for symbol, out in results:
        print(f"{symbol.name:<32} {out.name}")
        if out.name not in ok_names:
            ok = False
    print("=" * 65 + "\n")

    lifecycle.stop()
    sys.exit(0 if ok and len(results) == len(HAPPY_SEQUENCE) else 1)


if __name__ == "__main__":
    main()
