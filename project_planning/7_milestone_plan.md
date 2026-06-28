# Milestone Plan

## Milestone 1: Central Manager Foundation
### Objective
Create the Python project skeleton, configuration, logging, and Flask application structure.

### Deliverables
- project structure
- app factory
- config management
- logging setup
- base database connection
- health endpoint

### Acceptance criteria
- manager starts successfully
- health endpoint returns OK
- logs are written properly

---

## Milestone 2: Database Layer
### Objective
Implement SQLite models and schema.

### Deliverables
- agents table
- events table
- analysis_results table
- alerts table

### Acceptance criteria
- tables are created
- data can be inserted and queried

---

## Milestone 3: TCP Receiver
### Objective
Receive JSON events from endpoint agents.

### Deliverables
- socket server
- validator
- event ingestion endpoint

### Acceptance criteria
- manager receives and parses events
- malformed messages are rejected

---

## Milestone 4: Rule Engine
### Objective
Detect suspicious events using lightweight rules.

### Deliverables
- SSH brute-force rule
- sudo failure rule
- suspicious command rule
- critical file modification rule

### Acceptance criteria
- suspicious events are flagged consistently

---

## Milestone 5: AI Analysis Service
### Objective
Send suspicious batches to Gemini API.

### Deliverables
- AI prompt template
- JSON parsing
- fallback behavior

### Acceptance criteria
- model returns structured analysis
- invalid responses are handled safely

---

## Milestone 6: Alerting System
### Objective
Send email alerts and store alert history.

### Deliverables
- SMTP integration
- email templates
- alert status storage

### Acceptance criteria
- alert email is delivered in test mode and real mode

---

## Milestone 7: Dashboard APIs
### Objective
Expose data for frontend display.

### Deliverables
- summary API
- events API
- analysis API
- alerts API

### Acceptance criteria
- dashboard can retrieve and display project status

---

## Milestone 8: Endpoint Agent
### Objective
Build the Linux agent in C.

### Deliverables
- log monitoring
- TCP client
- reconnect logic

### Acceptance criteria
- agent forwards new log lines successfully

---

## Milestone 9: Integration and Testing
### Objective
Connect all components and validate the full workflow.

### Deliverables
- end-to-end tests
- simulated attack scenarios
- results documentation

### Acceptance criteria
- full system works in a lab demo
