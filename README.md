# Lightweight Anomaly-Based IDS for MQTT Industrial IoT

A machine-learning intrusion detection system that detects **replay** and **false data injection (FDI)** attacks on MQTT-based Industrial IoT (IIoT) sensor networks, designed to run on resource-constrained edge hardware.

Built as my MEng Cyber Security thesis at the University of Limerick (2026).

![Detection performance](docs/detection_performance.png)

## Why this matters

MQTT is the default messaging protocol for IIoT sensors, but in many deployments it runs without TLS or authentication to save resources. That leaves two integrity attacks largely invisible to conventional tools:

- **Replay:** an attacker captures legitimate sensor messages and re-sends them later, masking real conditions.
- **False data injection:** an attacker publishes well-formed messages with fabricated readings on a legitimate topic.

Both produce protocol-valid traffic, so signature-based IDS tools do not flag them. This project detects them from **behavioural features of the traffic itself**, with no changes to the MQTT protocol, broker or devices.

## Results

Evaluated on 900 labelled 30-second feature windows (270 held-out test windows):

| Model | Type | Accuracy | Recall | False positive rate | Inference latency |
|---|---|---|---|---|---|
| Random Forest | Supervised baseline | **97.8%** | 93.1% | **0.5%** | 0.12 ms / window |
| One-Class SVM | Unsupervised (normal data only) | 90.0% | 95.8% | 12.1% | 0.01 ms / window |
| Isolation Forest | Unsupervised (normal data only) | 88.9% | **100%** | 15.2% | 0.15 ms / window |

Key findings:

- **Isolation Forest caught every attack window** without ever seeing a labelled attack during training, which matters where attack data is scarce.
- **Random Forest gives the best balance** (0.5% false positive rate) when labelled attack data is available.
- **All three models run on a 1 vCPU / 1 GB RAM VM** (representative of an edge gateway) with no measurable penalty compared with a full workstation.
- Lesson learned: an early run labelled whole capture files as "attack" even though only the temperature topic was attacked. That pushed the false positive rate to 72.2%. Labelling at the topic level fixed it: **label granularity must match attack granularity.**

Full per-condition results are in [`results/`](results/).

## How it works

```
 Sensor publishers ──► Mosquitto broker ◄── Replay / FDI attackers
   (temp 1 Hz,             (localhost)
    pressure 5 Hz,              │
    flow 0.1 Hz)                ▼
                     Packet capture (Scapy)  ──►  .pcap
                                │
                                ▼
                  MQTT parser + feature extraction (30 s windows per topic)
                                │
                                ▼
          Isolation Forest · One-Class SVM · Random Forest (scikit-learn)
                                │
                                ▼
               Detection + resource metrics  ──►  results/*.csv
```

Features extracted per topic, per 30-second window:

- **Timing:** inter-arrival time mean, variance, min, max and 95th percentile (replayed messages inflate the publish rate).
- **Packet identifier sequence:** repeated and non-monotonic MQTT packet IDs.
- **Payload distribution:** mean, standard deviation, min and max of sensor values (injected values fall outside the plausible range).

## Repository layout

| Path | Purpose |
|---|---|
| `broker/` | Mosquitto configuration (local, unauthenticated testbed) |
| `sensors/` | Simulated IIoT sensor publishers and a monitoring subscriber |
| `attacks/` | Replay and FDI attack simulators (FDI supports `spike` and `drift` strategies) |
| `capture/` | Scapy packet capture on the broker port |
| `features/` | MQTT packet parser and windowed feature extraction |
| `models/` | Model training and evaluation (detection + resource metrics) |
| `data/pcap/` | Captured traffic for each condition: normal, replay, FDI, combined (gzip-compressed; run `gunzip data/pcap/*.gz` before use) |
| `data/features/` | Labelled feature datasets extracted from the captures |
| `results/` | Evaluation output |

## Quick start: reproduce the results

The labelled feature datasets are included, so you can reproduce the results without re-running the testbed:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

python3 models/train_models.py --features-dir data/features --out-dir results
```

## Full pipeline: generate the dataset yourself

Developed and tested on Kali Linux with Python 3.

```bash
# 1. Install and start the broker
sudo apt install mosquitto mosquitto-clients
mosquitto -c broker/mosquitto.conf -v

# 2. In a second terminal, start the capture (raw sockets need sudo)
sudo python3 capture/packet_capture.py --condition normal --duration 1800

# 3. In a third terminal, start the sensors
./run_sensors_only.sh 1800
```

For the attack conditions, change `--condition` and run an attacker alongside the sensors:

```bash
# Replay
python3 attacks/replay_attack.py --topic sensors/reactor1/temperature \
    --delay-min 5 --delay-max 30 --duration 1750

# False data injection
python3 attacks/fdi_attack.py --topic sensors/reactor1/temperature \
    --sensor-type temperature --strategy spike --duration 1750
```

Use both attackers together for the `combined` condition. Then extract features from each capture and train:

```bash
python3 features/extract_features.py --pcap data/pcap/<condition>_<timestamp>.pcap \
    --window-seconds 30 --out data/features/<condition>_features.csv

python3 models/train_models.py --features-dir data/features --out-dir results
```

Use `run_sensors_only.sh` (no subscriber) when capturing datasets. A subscriber causes the broker to send extra PUBLISH packets with their own packet IDs, which would distort the identifier-sequence features. `run_testbed.sh` includes a subscriber and is for interactive monitoring only.

## Design notes

- **Replay at the MQTT session level:** the attacker subscribes, buffers messages and republishes them through a new client session. This models the same adversary capability as raw packet re-injection and produces genuine duplicate PUBLISH traffic, without the complexity of spoofing TCP sequence numbers.
- **Stateless feature extraction:** features are computed per window only, and the anomaly models learn the "normal" baseline during training.

## Safety

The broker configuration is deliberately unauthenticated and bound to `127.0.0.1` to model a low-overhead IIoT deployment. Run it only on an isolated lab machine. The attack scripts are for research and detection testing in your own testbed.

## Tech stack

Python · scikit-learn · Pandas · NumPy · Scapy · Paho-MQTT · Eclipse Mosquitto · VirtualBox · Kali Linux

## Author

**Bolu Akanji**, MEng Cyber Security, University of Limerick
[LinkedIn](https://www.linkedin.com/in/boluwatife-akanji-847513192/)
