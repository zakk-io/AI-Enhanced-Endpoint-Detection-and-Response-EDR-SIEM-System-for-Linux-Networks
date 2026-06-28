# Design Documents

## 1. Problem statement
Traditional security monitoring tools can be heavy, difficult to deploy, and noisy. Student projects also become unrealistic when they try to train custom AI models with limited data. This project solves that by combining:
- lightweight endpoint collection,
- central event aggregation,
- rule-based filtering,
- LLM-based threat interpretation,
- automated alerts,
- dashboard visibility.

## 2. Objectives
### Main objective
Build a lightweight AI-assisted EDR/SIEM prototype for Linux endpoints.

### Specific objectives
- Collect Linux security logs from endpoints
- Forward logs to a central manager
- Validate and normalize incoming events
- Store events in a relational database
- Detect suspicious patterns with rules
- Analyze suspicious batches using an LLM API
- Send email alerts for threats
- Display events and alerts on a dashboard

## 3. Functional requirements
- Receive JSON log events from agents
- Validate fields and reject malformed data
- Store raw and normalized events
- Maintain agent status
- Trigger analysis only for suspicious events
- Send email alerts when threat is confirmed
- Expose dashboard API endpoints

## 4. Non-functional requirements
- Low resource usage on endpoints
- Fast ingestion on the manager
- Reliability under disconnected agents
- Traceable logs for auditing
- Easy maintenance and extension
- Simple deployment on Ubuntu

## 5. Scope
### Included
- Linux auth logs
- sudo logs
- suspicious shell command logs
- file integrity-related events
- email notifications
- dashboard summaries

### Excluded
- Windows endpoints
- kernel modules
- malware analysis sandbox
- enterprise-scale cluster design

## 6. Risks and mitigations
### Risk: LLM API failure
Mitigation: cache or fallback to rule-only classification.

### Risk: noisy alerts
Mitigation: batch suspicious logs and use thresholds.

### Risk: malformed agent payloads
Mitigation: strict schema validation and rejection.

### Risk: agent disconnects
Mitigation: reconnect logic and keepalive strategy.

### Risk: scope creep
Mitigation: stick to Linux, one manager, one database, one dashboard.

## 7. Threat scenarios to simulate
- repeated failed SSH logins
- invalid sudo attempts
- successful root login after failures
- suspicious script download and execution
- unauthorized user creation
- critical file modification

## 8. Evaluation approach
Measure:
- ingestion latency
- AI response time
- alert delay
- false positives
- detection on simulated attacks
- endpoint resource usage

## 9. Defense-friendly claims
- lightweight monitoring prototype
- AI-assisted threat interpretation
- practical log aggregation architecture
- modular design with future extension
- realistic academic proof of concept
