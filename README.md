# TIRESIAS
This repository contains all the files and source codes for the paper: Inside Matter’s Black Box: Automated Property-Guided Testing via Active Learning.

 TIRESIAS learns Mealy finite-state-machine models from a physical Matter device by sending PASE, commissioning, and CASE input sequences through a patched `chip-tool`. 

## Repository layout

| Path | Purpose |
|---|---|
| `run_learner.sh` | Starts the isolated TTT runner with a phase, private config, and fresh output directory. |
| `PASE/`, `COMMISSIONING/`, `CASE/` | Phase symbols and hardware mappers. |
| `mapper/`, `sul_server.py` | Shared command mapper and native phase preparation used by the hardware backend. |
| `learner/` | LearnLib TTT and guided Wp Java code; `build.sh` rebuilds `learner/target/learner.jar`. |
| `fsm_checker/` | Optional FSM parsing, composition, and nuXmv property checking. |
| `fsm/` | Outputs of each device during each phase |
| `cache/` | a repeated query is answered from the cache when it's already executed on the device.|
| `logs/` | record every membership query (MQ) and equivalence query (EQ), whether it was answered from the cache (HIT) or executed on the device (MiSS), and the final totals, including the number of states, queries, and the running time.  |
| `fsm_checker/fsm_merger` | Merge the FSMs obtained by TIRESIAS into a single FSM |



## Prerequisites

The runner is Linux-only. The host used for this project reports Ubuntu 22.04.4 LTS, Python 3.10.12, OpenJDK 17.0.19, Maven 3.6.3, and Graphviz 2.43.0. The code requires Python 3.10 or newer, Java 11 or newer, Maven, and Git; Graphviz is only needed to render DOT files.

```bash
python3 -m pip install -r requirements.txt
mvn -q -f learner/pom.xml package
```


## Prepare the patched controller

The controller patch in `patch/connectedhomeip_tiresias.patch` starts from the official [connectedhomeip](https://github.com/project-chip/connectedhomeip) commit `63c8f9fef6f5cbf30b675f0ff33f8e744390feb8`. 

From the TIRESIAS directory, run:

```bash
cd /absolute/path/to/TIRESIAS
TIRESIAS_DIR="$(pwd)"
git clone https://github.com/project-chip/connectedhomeip.git ../connectedhomeip-tiresias
cd ../connectedhomeip-tiresias
git checkout 63c8f9fef6f5cbf30b675f0ff33f8e744390feb8
git submodule update --init --recursive
git apply --check "$TIRESIAS_DIR/patch/connectedhomeip_tiresias.patch"
git apply "$TIRESIAS_DIR/patch/connectedhomeip_tiresias.patch"
source scripts/activate.sh
./scripts/examples/gn_build_example.sh examples/chip-tool out/linux-x64-chip-tool
```


## How to Configure one device

There are several ways to commission a device. In all cases you first need a 2.4 GHz Wi-Fi network, and the machine running `chip-tool` must be on the same network as the device.

### Option 1: Commission with Apple Home first

1. Add the device in the Apple Home app as usual. This joins the device to the Wi-Fi network and creates the first fabric.
2. In the Home app, open the accessory's settings and choose Turn On Pairing Mode. The app shows an 11-digit setup code.
3. Use that code to add `chip-tool` as a second controller:


### Option 2: Commission directly with chip-tool

This requires Bluetooth on the host machine.

1. Put the device in pairing mode. Factory reset it if it was paired before.

2. Decode the setup code. The number printed on the box is an encoded pairing code, not the passcode itself:

   ```bash
   chip-tool payload parse-setup-payload <code-on-the-box>
   ```

3. Commission the device over Bluetooth using the decoded passcode and discriminator:

   ```bash
   chip-tool pairing ble-wifi <node-id> <ssid> <wifi-password> <passcode> <discriminator>
   ```

   Alternatively, `code-wifi` accepts the code on the box directly, without decoding:

   ```bash
   chip-tool pairing code-wifi <node-id> <ssid> <wifi-password> <code-on-the-box>
   ```

## Run TTT with guided Wp

1. Start the SUL server, replacing the placeholder values with your device's settings:

   ```bash
   DEVICE_IP='DEVICE_IP_HERE' PASSCODE='SETUP_PASSCODE_HERE' \
   BETA_DIR='/absolute/path/to/existing-beta-storage' \
   STORAGE_DIR='/absolute/path/to/dedicated-alpha-storage' \
   CHIP_TOOL='/absolute/path/to/chip-tool' \
   python3 sul_server.py
   ```

   | Variable | Set it to |
   |---|---|
   | `DEVICE_IP` | The device's IP address |
   | `PASSCODE` | The decoded setup passcode (see "Decoding the setup code") |
   | `BETA_DIR` | Absolute path to the storage directory of the beta fabric already commissioned to the device |
   | `STORAGE_DIR` | Absolute path to a directory used only for the alpha fabric's storage |
   | `CHIP_TOOL` | Absolute path to the patched `chip-tool` binary |

   Keep the node ID and port number at their defaults.

2. In a second terminal, start the learner for other devices:

   ```bash
   ./learner.sh PASE
   ```
   The phase can also be `COMMISSIONING` or `CASE`.


3. Merge the fsm
   
   ```bash
   path_to/TIRESIAS/fsm_checker/fsm_merger/
   compose.py
   ```

4. Run the property based checking

   ```bash
   path_to/TIRESIAS/fsm_checker/
   check.py
   ```

Note: Since connectedhomeip is always in process and we have actively working with Matter SIRT, they may have fixed a lot of issues.