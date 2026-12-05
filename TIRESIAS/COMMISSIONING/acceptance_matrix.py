import csv
import logging
import os
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mapper.lifecycle import LifecycleManager
from mapper.parameter_store import ParameterStore
from COMMISSIONING.query_executor import CommQueryExecutor
from COMMISSIONING.alphabet import CommInputSymbol, CommOutputSymbol

logging.basicConfig(level=logging.INFO,
                     format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")
logger = logging.getLogger("COMMISSIONING.acceptance_matrix")

CHIP_TOOL = os.environ.get(
    "CHIP_TOOL",
    os.path.expanduser("~/MATTER/connectedhomeip/out/linux-x64-chip-tool/chip-tool"))

NODE_ID, PIN, IP, PORT = 1, 20202021, "::1", 5540

ACCESS_SEQ_PATH = os.path.expanduser("~/MATTER/matterdiff/fsm/commissioning_access_sequences.json")
OUT_CSV = os.path.expanduser("~/MATTER/matterdiff/fsm/commissioning_acceptance_matrix.csv")

DEMOTED_SYMBOLS = [
    CommInputSymbol.COMM_ATTEST_ZERO_NONCE,
    CommInputSymbol.COMM_CSR_ZERO_NONCE,
    CommInputSymbol.COMM_ADD_NOC_ZERO_IPK,
    CommInputSymbol.COMM_ADD_NOC_DUP_NOCVALUE,
]

_ACCEPTED_OUTPUTS = {
    CommOutputSymbol.COMM_ATTESTATION_SENT,
    CommOutputSymbol.COMM_CSR_RECEIVED,
    CommOutputSymbol.COMM_NOC_INSTALLED,
}


def load_access_sequences():
    with open(ACCESS_SEQ_PATH) as f:
        raw = json.load(f)
    sequences = {}
    for state, symbol_names in raw.items():
        sequences[state] = [CommInputSymbol[name] for name in symbol_names]
    return sequences


def main():
    if not os.path.exists(ACCESS_SEQ_PATH):
        logger.error("Access sequences not found at %s -- run ./run_learner.sh COMMISSIONING "
                     "to convergence first (writes this file automatically on completion).",
                     ACCESS_SEQ_PATH)
        sys.exit(1)

    sequences = load_access_sequences()
    logger.info("Loaded %d states from %s", len(sequences), ACCESS_SEQ_PATH)

    store = ParameterStore(node_id=NODE_ID, pin=PIN, ip=IP, port=PORT, chip_tool_path=CHIP_TOOL)
    lifecycle = LifecycleManager(chip_tool_bin=CHIP_TOOL, device_ip=IP)
    executor = CommQueryExecutor(lifecycle=lifecycle, store=store)

    os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)
    rows = []

    for state, access_seq in sequences.items():
        access_names = [s.name for s in access_seq]
        for demoted in DEMOTED_SYMBOLS:
            symbols = access_seq + [demoted]
            prefix_outputs, results = executor.run(symbols)
            final_out = results[-1][1] if results else None
            reached_state = len(results) == len(symbols)
            verdict = ("ACCEPTED" if reached_state and final_out in _ACCEPTED_OUTPUTS
                       else "REJECTED" if reached_state
                       else "UNREACHABLE (access sequence itself failed)")
            logger.info("%-4s %-28s -> %-40s %s", state, demoted.name,
                        final_out.name if final_out else "N/A", verdict)
            rows.append({
                "state": state,
                "access_sequence": ",".join(access_names),
                "symbol": demoted.name,
                "output": final_out.name if final_out else "N/A",
                "verdict": verdict,
            })

    with open(OUT_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["state", "access_sequence", "symbol", "output", "verdict"])
        writer.writeheader()
        writer.writerows(rows)

    logger.info("Wrote %d rows to %s", len(rows), OUT_CSV)
    lifecycle.stop()


if __name__ == "__main__":
    main()
