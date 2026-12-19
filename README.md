<p align="center">
  <img src="docs/project-icon.svg" alt="PROVE-CPS · Who Is Responsible for Missing Device Evidence?" width="120">
</p>

<p align="center">
  <a href="docs/RESEARCH.md"><img src="https://img.shields.io/badge/Research-Guide-2463C5.svg" alt="Research Guide"></a>
  <a href="prototype/provecps/"><img src="https://img.shields.io/badge/Source-Code-0B806F.svg" alt="Source Code"></a>
  <a href="contracts/src/Registry.sol"><img src="https://img.shields.io/badge/Registry-Contract-7247B5.svg" alt="Registry Contract"></a>
  <a href="experiments/results/"><img src="https://img.shields.io/badge/Run-Experiments-AC521E.svg" alt="Run Experiments"></a>
</p>

# PROVE-CPS · Who Is Responsible for Missing Device Evidence?

> A gateway can publish a valid commitment to an incomplete event log. **PROVE-CPS** gives an auditor independent evidence of what a device sent and which gateway accepted responsibility for it.
>
> - 🧾 **Custody receipts** bind each gateway to an anchoring deadline.
> - 👁️ **Independent witnesses** receive device checkpoints over a second path and raise disputes when evidence is missing.
> - ⚖️ **A registry contract** checks the response against the committed policy and the time allowed for outages.

## 📦 What's included

- [x] [Registry contract](contracts/src/Registry.sol), [comparisons](contracts/src/Baselines.sol) and [tests](contracts/test/)
- [x] [Device, gateway and witness agents](prototype/provecps/) and [TLA+ model](formal/)
- [x] [Ledger testbed](testbed/) and [experiment logs and summaries](experiments/results/)

[Full research guide](docs/RESEARCH.md)

## 🚀 Quick start

<details>
<summary>Clone the repository</summary>

```bash
git clone https://github.com/hamzalabwork-sudo/PROVE-CPS.git
cd PROVE-CPS
```

</details>

Inspect the [v3 summary](experiments/results/numbers_v3.json) and [v4 summary](experiments/results/numbers_v4.json) directly. To rebuild tables from the saved v3 trials, start at the repository root with Python 3.12 or later and `gunzip`.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r prototype/requirements.txt
gunzip -k experiments/results/matrix_v3.jsonl.gz
python prototype/analyze.py experiments/results/matrix_v3.jsonl
python prototype/tables.py experiments/results/matrix_v3.jsonl
```

These steps use the recorded logs. New campaigns require the HAI 23.05 dataset, distributed separately under CC BY-SA 4.0.

## 📊 Distinguishing an omission from an outage

The policy requires the full content of critical events and evidence of existence for routine events. Attribution assumes an honest device, a working ledger and at least one honest witness with a path around the gateway.

| Experiment | Outcome |
|---|---|
| Honest gateways in the v3 campaign | 0 convictions in 1,388 trials, including 680 with a 120-second partition |
| Devices without an independent witness | An alarm was possible, but responsibility could not be assigned |
| [Real-time Besu tests](experiments/results/besu_rt_v4.jsonl.gz) in v4 | 1,610 of 1,610 required events attributed across 13 trials |

The response window matters. In the real-time tests, an honest gateway answered all notices after a 120-second outage. A 360-second outage exceeded the 300-second window and led to a conviction.

## 🧮 The cost of retaining more detail

At a 30-second deadline for full events, the default policy used 72% less gas than fixed-interval Merkle batching across both test splits. A witnessed device recorded a full-content event in 27 of 52 attack windows. A stricter policy covered all 52 windows and reduced the gas saving to 21%.

## 📬 Contact

For questions about the study or its implementation, [open an issue](https://github.com/hamzalabwork-sudo/PROVE-CPS/issues).
