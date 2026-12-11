# EOX collector

Collects public end-of-life (EoL / EoSL) dates for network and security hardware
and merges them into a single file: **`eox.json`**.

## Sources

For each part number, the official vendor source wins; EOSL.ai fills the gaps.

| Vendor | Source |
|---|---|
| Fortinet | Official hardware lifecycle RSS feed |
| Palo Alto Networks | Official hardware end-of-life page |
| Extreme Networks | Official end-of-sale / end-of-support spreadsheets |
| Stormshield | endoflife.date |
| WatchGuard | Official End of Life Policy page |
| Juniper Networks | Official per-series EOL pages (SKU level) |
| Check Point | Official support life cycle policy (appliances) |
| TP-Link Omada | Official business EOS list (PDF); end of support computed with the vendor policy (EOS + 3 years, Campus + 5 years) |
| Others (Cisco, HPE/Aruba, Arista, F5, ...) | EOSL.ai |

Software / OS release cycles are stored under `os`: FortiOS, PAN-OS, IOS XE, BIG-IP, ESXi, vCenter, Windows Server, ...
(endoflife.date), Junos OS (Juniper) and Check Point Gaia (Check Point).

## Output

`eox.json`:

```json
{
  "generated": "2026-12-11T03:17:00Z",
  "by_source": { "fortinet": 1497, "pa": 73, "extreme": 14055, "storm": 36, "eosl": 21165 },
  "refs": {
    "FORTIGATE-100F": {
      "v": "Fortinet", "f": "FortiGate",
      "eos": "2026-04-16", "eol": "2031-04-16", "lsed": "2030-04-16",
      "sw": "", "repl": [], "url": "...", "src": "fortinet"
    }
  }
}
```

| Field | Meaning |
|---|---|
| `v` / `f` | vendor / product family |
| `eos` | end of sale |
| `eol` | end of support |
| `sec` | end of security / vulnerability fixes (when published) |
| `lsed` | last service extension date (Fortinet) |
| `sw` | last supported software version |
| `repl` | replacement product(s) |
| `url` | vendor bulletin |
| `src` | source used for this entry |

## Schedule

A GitHub Actions workflow runs every night and commits `eox.json` when it changes.
It can also be started manually from the **Actions** tab (*Run workflow*).

## Run locally

```bash
python3 collector.py   # standard library only, no dependencies
```

All data comes from public vendor pages. Always confirm critical dates against the
vendor bulletin linked in `url`.
