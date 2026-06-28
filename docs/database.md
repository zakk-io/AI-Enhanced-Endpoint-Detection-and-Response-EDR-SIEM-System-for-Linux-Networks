# Database Design

## Tables

### agents
Stores endpoint identity and activity timestamps.

Fields:
- id
- agent_id
- hostname
- ip_address
- first_seen
- last_seen
- status

### events
Stores every received log event.

Fields:
- id
- event_id
- agent_id
- event_type
- severity_hint
- raw_message
- parsed_message
- created_at

### analysis_results
Stores AI or rule-based analysis output.

Fields:
- id
- event_id
- threat_detected
- threat_level
- confidence_score
- analysis_summary
- recommended_action
- analyzed_at

### alerts
Stores alert delivery history.

Fields:
- id
- analysis_id
- alert_type
- recipient
- status
- sent_at

## Relationships
- One agent can produce many events.
- One event can have one analysis result.
- One analysis result can produce one or more alerts.

## Indexes
Recommended indexes:
- agents.agent_id
- events.agent_id
- events.created_at
- events.event_type
- analysis_results.threat_level
- alerts.sent_at

## ER diagram
```mermaid
erDiagram
    AGENTS ||--o{ EVENTS : produces
    EVENTS ||--|| ANALYSIS_RESULTS : has
    ANALYSIS_RESULTS ||--o{ ALERTS : creates

    AGENTS {
        int id
        string agent_id
        string hostname
        string ip_address
        datetime first_seen
        datetime last_seen
        string status
    }

    EVENTS {
        int id
        string event_id
        int agent_id
        string event_type
        string severity_hint
        text raw_message
        text parsed_message
        datetime created_at
    }

    ANALYSIS_RESULTS {
        int id
        int event_id
        boolean threat_detected
        string threat_level
        float confidence_score
        text analysis_summary
        text recommended_action
        datetime analyzed_at
    }

    ALERTS {
        int id
        int analysis_id
        string alert_type
        string recipient
        string status
        datetime sent_at
    }
```

## Design rationale
The schema is intentionally simple so it is easy to explain in a final-year defense, while still being strong enough to support real log ingestion and alert history.
