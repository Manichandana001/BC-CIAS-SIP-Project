# Results Section Guide

## Suggested Sections

1. Experimental setup
2. Functional validation
3. Computational performance
4. Communication overhead
5. Dynamic operation evaluation
6. Blockchain audit traceability

## What To Report

- Successful CIAS-SIP upload, sanitization, storage, proof generation, verification, and blockchain logging.
- Dynamic insert, modify, and delete support through EDLIT.
- Audit `PASS` for valid bundles and `FAIL` for tampered bundles.

## Metrics To Collect

- Upload latency
- Audit latency
- Dynamic operation latency
- Proof generation time
- Verification time
- Blockchain commit latency
- Number of active blocks before and after updates

These are available from:

- `GET /api/system_metrics`
- `GET /api/audit_history`
- `GET /api/dynamic_history`
- `GET /api/blockchain_history`

## Formula Notes

- Average latency:
  `sum(all trial latencies) / number of trials`
- Success rate:
  `(successful runs / total runs) * 100`
- Communication cost:
  `request bytes + response bytes` per phase
- Storage overhead:
  `(sanitized bundle size - original file size) / original file size`

## Honest Architecture Statement

Use this wording in the paper:

`BC-CIAS-SIP implements the CIAS-SIP certificateless auditing workflow as the cryptographic core and augments it with blockchain-based immutable audit logging and decentralized audit traceability.`

## Results Paragraph Starter

`The implemented BC-CIAS-SIP prototype successfully completed the end-to-end workflow comprising certificateless key generation, file tagging, sanitization, outsourced storage, challenge-response proof generation, verifier-side proof validation, and immutable audit logging on blockchain. The experimental results show that the system preserves audit correctness while supporting dynamic insert, modify, and delete operations through the EDLIT structure.`
