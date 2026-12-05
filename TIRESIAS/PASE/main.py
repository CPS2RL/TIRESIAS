import os
import sys
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mapper.lifecycle       import LifecycleManager
from mapper.parameter_store import ParameterStore
from PASE.query_executor    import PaseQueryExecutor
from PASE.alphabet          import PaseInputSymbol, PaseOutputSymbol

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("PASE.main")

CHIP_TOOL = os.environ.get(
    "CHIP_TOOL",
    os.path.expanduser("~/MATTER/connectedhomeip/out/linux-x64-chip-tool/chip-tool"))

NODE_ID = 1
PIN     = 20202021
IP      = "::1"
PORT    = 5540

I = PaseInputSymbol

SCENARIOS = {
    "baseline (happy path)": [I.PASE_START, I.PASE_PBKDF_REQUEST, I.PASE_PAKE1, I.PASE_PAKE3],
}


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

    store = ParameterStore(node_id=NODE_ID, pin=PIN, ip=IP, port=PORT, chip_tool_path=CHIP_TOOL)
    lifecycle = LifecycleManager(chip_tool_bin=CHIP_TOOL, device_ip=IP)
    executor = PaseQueryExecutor(lifecycle=lifecycle, store=store)

    print("\n" + "=" * 65)
    print("F-PASE RUN RESULTS")
    print("=" * 65)

    for name, symbols in SCENARIOS.items():
        try:
            results = executor.run(symbols)
        except Exception:
            logger.exception("Fatal error during scenario: %s", name)
            lifecycle.stop()
            sys.exit(1)

        print(f"\n--- {name} ---")
        for symbol, out in results:
            print(f"  {symbol.name:<28} -> {out.name}")

        final_symbol, final_out = results[-1]
        verdict = "OK (handshake completed)" if final_out == PaseOutputSymbol.PASE_COMPLETE else "FAILED"
        print(f"  verdict: {verdict}")

    print("\n" + "=" * 65 + "\n")
    lifecycle.stop()


if __name__ == "__main__":
    main()
