# BC-CIAS-SIP Deployment Checklist

## Backend

1. Configure AWS credentials on the machine running the backend.
2. Export the variables from `.env.example`.
3. Run `python3 kgc_simulator.py` once after a clean deployment.
4. Start the CSP service:
   `python3 cloud_server/csp_server.py`
5. Start the API service:
   `python3 ui_api.py`

## Blockchain

1. Start Ganache on the same machine as the backend:
   `ganache --host 127.0.0.1 --port 8545`
2. Deploy the contract:
   `cd blockchain && truffle migrate --reset`
3. Copy the deployed contract address into `AUDIT_CONTRACT_ADDRESS`.

## Health Checks

- `GET /api/project_status`
- `GET /api/csp_health`
- `GET /api/blockchain_history`

## Demo Flow

1. Upload a file through `/api/upload`.
2. Confirm it appears in `/api/list_files`.
3. Inspect bundle details in `/api/file_details?filename=<name>`.
4. Run an audit through `/api/run_audit`.
5. Confirm the blockchain record in `/api/blockchain_history`.
6. Apply one update through `/api/dynamic_operation`.
7. Confirm the operation in `/api/dynamic_history`.

## Dynamic Operation Payload

`POST /api/dynamic_operation`

```json
{
  "filename": "sanitized_owner_1_20260331_063724_83c7e4.ciassip.json",
  "operation": "modify",
  "position": 1,
  "new_content": "Email: updated@example.com"
}
```
