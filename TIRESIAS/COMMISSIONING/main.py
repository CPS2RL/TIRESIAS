import os
import sys
import logging

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mapper.lifecycle        import LifecycleManager
from mapper.parameter_store  import ParameterStore
from COMMISSIONING.query_executor import CommQueryExecutor
from COMMISSIONING.alphabet  import CommInputSymbol

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("COMMISSIONING.main")

CHIP_TOOL = os.environ.get(
    "CHIP_TOOL",
    os.path.expanduser("~/MATTER/connectedhomeip/out/linux-x64-chip-tool/chip-tool"))

NODE_ID = 1
PIN     = 20202021
IP      = "::1"
PORT    = 5540

I = CommInputSymbol

SCENARIOS = {
    "baseline (happy path)": [
        I.COMM_ARM_FAILSAFE, I.COMM_ATTESTATION_REQUEST,
        I.COMM_CERT_CHAIN_REQUEST_DAC, I.COMM_CERT_CHAIN_REQUEST_PAI,
        I.COMM_CSR_REQUEST, I.COMM_ADD_TRUSTED_ROOT_CERT, I.COMM_ADD_NOC,
    ],
    "2.2.3 AttestationRequest zero nonce": [
        I.COMM_ARM_FAILSAFE, I.COMM_ATTEST_ZERO_NONCE,
        I.COMM_CERT_CHAIN_REQUEST_DAC, I.COMM_CERT_CHAIN_REQUEST_PAI,
        I.COMM_CSR_REQUEST, I.COMM_ADD_TRUSTED_ROOT_CERT, I.COMM_ADD_NOC,
    ],
    "2.2.4 CSRRequest zero nonce": [
        I.COMM_ARM_FAILSAFE, I.COMM_ATTESTATION_REQUEST,
        I.COMM_CERT_CHAIN_REQUEST_DAC, I.COMM_CERT_CHAIN_REQUEST_PAI,
        I.COMM_CSR_ZERO_NONCE, I.COMM_ADD_TRUSTED_ROOT_CERT, I.COMM_ADD_NOC,
    ],
    "2.2.5 AddNOC all-zero IPK": [
        I.COMM_ARM_FAILSAFE, I.COMM_ATTESTATION_REQUEST,
        I.COMM_CERT_CHAIN_REQUEST_DAC, I.COMM_CERT_CHAIN_REQUEST_PAI,
        I.COMM_CSR_REQUEST, I.COMM_ADD_TRUSTED_ROOT_CERT, I.COMM_ADD_NOC_ZERO_IPK,
    ],
    "2.2.6 AddNOC duplicate NOCValue field": [
        I.COMM_ARM_FAILSAFE, I.COMM_ATTESTATION_REQUEST,
        I.COMM_CERT_CHAIN_REQUEST_DAC, I.COMM_CERT_CHAIN_REQUEST_PAI,
        I.COMM_CSR_REQUEST, I.COMM_ADD_TRUSTED_ROOT_CERT, I.COMM_ADD_NOC_DUP_NOCVALUE,
    ],
}

_ACCEPTED_OUTPUTS = {
    "COMM_FAILSAFE_ARMED", "COMM_ATTESTATION_SENT",
    "COMM_CERT_DAC_RECEIVED", "COMM_CERT_PAI_RECEIVED",
    "COMM_CSR_RECEIVED", "COMM_ROOT_CERT_INSTALLED",
    "COMM_NOC_INSTALLED", "COMM_ACL_WRITTEN",
}

_VULN_VERDICT = {
    I.COMM_ATTEST_ZERO_NONCE:    ("COMM_ATTESTATION_SENT", "accepted all-zero AttestationNonce"),
    I.COMM_CSR_ZERO_NONCE:       ("COMM_CSR_RECEIVED", "accepted all-zero CSRNonce"),
    I.COMM_ADD_NOC_ZERO_IPK:     ("COMM_NOC_INSTALLED", "accepted all-zero IPK"),
    I.COMM_ADD_NOC_DUP_NOCVALUE: ("COMM_NOC_INSTALLED", "accepted duplicated NOCValue TLV field"),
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
    executor = CommQueryExecutor(lifecycle=lifecycle, store=store)

    print("\n" + "=" * 65)
    print("F-COMM RUN RESULTS")
    print("=" * 65)

    all_ok = True
    for name, symbols in SCENARIOS.items():
        try:
            prefix_outputs, results = executor.run(symbols)
        except Exception:
            logger.exception("Fatal error during scenario: %s", name)
            lifecycle.stop()
            sys.exit(1)

        print(f"\n--- {name} ---")
        print(f"PASE prefix: {len(prefix_outputs)} steps, "
              f"final={prefix_outputs[-1].name if prefix_outputs else 'N/A'}")
        for symbol, out in results:
            print(f"  {symbol.name:<28} {out.name}")
            if out.name not in _ACCEPTED_OUTPUTS:
                all_ok = False

        if len(results) != len(symbols):
            all_ok = False

        final_symbol = symbols[-1]
        if final_symbol in _VULN_VERDICT and results:
            final_out = results[-1][1]
            accepted_name, desc = _VULN_VERDICT[final_symbol]
            verdict = (f"VULNERABLE ({desc})" if final_out.name == accepted_name
                       else f"OK (rejected -- {desc.replace('accepted', 'did not accept')})")
            print(f"  verdict: {verdict}")

    print("\n" + "=" * 65 + "\n")

    lifecycle.stop()
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
