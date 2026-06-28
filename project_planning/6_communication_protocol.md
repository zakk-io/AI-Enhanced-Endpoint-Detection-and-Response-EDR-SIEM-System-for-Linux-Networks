# Communication Protocol

## Transport
- TCP socket
- JSON messages
- line-delimited payloads for simplicity

## Message format
```json
{
  "agent_id": "agent001",
  "hostname": "ubuntu-server",
  "ip_address": "192.168.1.100",
  "log_source": "/var/log/auth.log",
  "timestamp": "2026-06-20T10:00:00Z",
  "message": "Failed password for root from 10.0.0.5"
}
```

## Required fields
- agent_id
- hostname
- log_source
- timestamp
- message

## Optional fields
- ip_address
- process_name
- pid
- severity_hint

## Validation rules
- agent_id must not be empty
- timestamp must be ISO-8601
- message must be a non-empty string
- log_source must match an allowed source list

## Error responses
Example:
```json
{
  "status": "error",
  "reason": "missing required field: message"
}
```

## Design rationale
The protocol is simple enough for a C agent and easy to parse in Python. It is also easy to extend later with new fields.
