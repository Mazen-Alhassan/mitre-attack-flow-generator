# MITRE ATT&CK Flow Generator

A Python tool that draws out the steps an attacker could take to hit a system, with every step mapped to a real MITRE ATT&CK technique.

![Database Confidentiality Attack Flow](database_confidentiality_attack_graph.png)

## What it does

- You pick a target (a **database** or a **web app**) and what the attacker is after (**stealing data** or **tampering with it**)
- It builds a graph of the attack paths, from first access to final impact
- Each step shows its ATT&CK technique ID
- Saves a PNG of the graph and a JSON file of the same data

Some of the attack paths it covers: SQL injection, credential theft, insider threats, backup poisoning, session hijacking, cache poisoning and website defacement.

## How it works

1. The attack paths and techniques are defined in the script.
2. NetworkX turns the chosen paths into a graph.
3. Matplotlib draws it, colour-coded by path.

## Run it

```bash
pip install -r requirements.txt

python attack_graph_generator.py                                   # guided prompts
python attack_graph_generator.py -a database -s confidentiality    # straight to a graph
python attack_graph_generator.py --list                            # see all options
```

Useful flags: `--compact` for a tighter layout, `--label-mode full` for longer labels, `--attacks` to pick specific paths.

## Still to do

- Availability attacks (taking a system down)
- Network, cloud and IoT targets

## Built with

Python, NetworkX, Matplotlib
