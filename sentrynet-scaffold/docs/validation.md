# Validating SentryNet

This guide measures two things on your own traffic: how often the detector
raises a **false alarm** on normal traffic, and how often it **catches** the
attacks you run against it. Report both, with the counts, not just the good one.

## Before you start

- Only attack machines and networks you own. A home network, or two virtual
  machines on a host-only network, works well. Do not scan or flood a campus,
  school, or work network, even for a test. It can break acceptable-use rules.
- Use two machines (or VMs): the **target**, which captures traffic, and the
  **attacker**, which runs the attacks. Note the attacker's IP address.
- Keep your baseline captures and your held-out captures separate. Never
  evaluate on traffic the model was trained on.

## 1. Collect and train a baseline

On the target, capture several sessions of normal use (browsing, streaming,
idle) and train on most of them:

```bash
sudo python -m sentrynet.pipeline --interface <iface> --duration 300 --out data/baseline_browsing.csv
sudo python -m sentrynet.pipeline --interface <iface> --duration 300 --out data/baseline_streaming.csv
sudo python -m sentrynet.pipeline --interface <iface> --duration 300 --out data/baseline_idle.csv
python -m sentrynet.detection.train data/baseline_*.csv --out data/baseline_model.joblib
```

Then capture one more normal session that is **not** named `baseline_*`. This
is your held-out set for measuring false alarms:

```bash
sudo python -m sentrynet.pipeline --interface <iface> --duration 300 --out data/heldout_normal.csv
```

## 2. Capture each attack

Start a capture on the target, then run one attack from the attacker machine
while it records. Use bounded commands so they stop on their own.

Port scan, from the attacker:

```bash
sudo nmap -sS -p 1-1000 <target-ip>
```

SYN flood, bounded to 5,000 packets, from the attacker:

```bash
sudo hping3 -S -p 80 -i u1000 -c 5000 <target-ip>
```

On the target, one capture per attack (start it first, a minute is plenty):

```bash
sudo python -m sentrynet.pipeline --interface <iface> --duration 60 --out data/scan.csv
sudo python -m sentrynet.pipeline --interface <iface> --duration 60 --out data/flood.csv
```

## 3. Evaluate

```bash
python -m sentrynet.validation.evaluate --model data/baseline_model.joblib \
    --normal data/heldout_normal.csv \
    --attack port_scan=data/scan.csv --attack syn_flood=data/flood.csv \
    --attacker-ip <attacker-ip>
```

`--attacker-ip` matters. It limits the attack flows to traffic from the attacker,
so ordinary background traffic in the same capture doesn't change the rate.

The output looks like this:

```
False alarms on normal traffic: 3 of 412 flows (0.7%)
port_scan: flagged 18 of 20 flows (90.0%)
syn_flood: flagged 20 of 20 flows (100.0%)
```

(Those numbers are only an illustration of the format.)

## 4. Tune, then re-measure

If false alarms are too high, collect more varied baseline traffic first. That
usually helps more than changing the model. If real attacks are being flagged
but labeled `unknown`, adjust the thresholds at the top of
`src/sentrynet/triage/classifier.py`. After any change, rerun step 3 on the
same captures so the numbers are comparable.

## What to write down

Record the date, the network setup, how many baseline sessions you trained on,
and the three numbers above with their counts. For example: "Flagged 18 of 20
port-scan flows and 0.7% of 412 held-out normal flows, on a home network with
three baseline sessions." Only claim results you have actually measured this way.
