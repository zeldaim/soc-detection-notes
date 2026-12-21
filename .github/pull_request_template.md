## What changed

## What was measured
<!-- e.g. "tp_real_01 from my lab now passes", "public sample X no longer missed", "0 parity mismatches" -->

## Verification stage reached (README table)
- [ ] 2 synthetic tp/tn
- [ ] 3 Sigma ↔ Wazuh parity
- [ ] 4a public real logs
- [ ] 4b lab logs
- [ ] 5 live Wazuh
- [ ] 6 false-positive baseline

## Checklist
- [ ] `python run_tests.py --no-write`, `python wazuh_parity.py`, `sigma check ../rules/sigma` pass
- [ ] No unscrubbed user / host / domain names, SIDs or IPs in test files
