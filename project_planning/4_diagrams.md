# Diagrams

## High-level architecture
```text
Endpoint Agent
    |
    v
Central Manager Server
    |
    +--> Database
    |
    +--> Rule Engine
    |
    +--> AI Analysis Service
    |
    +--> Alerting Service
    |
    +--> Dashboard APIs
```

## Sequence diagram
```mermaid
sequenceDiagram
    participant A as Endpoint Agent
    participant M as Central Manager
    participant R as Rule Engine
    participant AI as AI Analysis
    participant DB as Database
    participant E as Email Alert

    A->>M: Send log event
    M->>DB: Store raw event
    M->>R: Evaluate rules
    R-->>M: Suspicious / Benign
    alt Suspicious
        M->>AI: Analyze batch
        AI-->>M: JSON threat result
        M->>DB: Store analysis
        M->>E: Send alert if needed
    else Benign
        M->>DB: Store normal classification
    end
```

## Component diagram
```mermaid
flowchart LR
    A[Endpoint Agent] --> M[Central Manager]
    M --> V[Validator]
    M --> N[Normalizer]
    M --> DB[(SQLite)]
    M --> R[Rule Engine]
    R --> Q[Analysis Queue]
    Q --> AI[Gemini AI Service]
    AI --> AL[Alert Engine]
    AL --> DB
    M --> D[Dashboard APIs]
```

## Data flow diagram
```mermaid
flowchart TD
    L[Linux Log Source] --> A[Endpoint Agent]
    A --> M[Central Manager]
    M --> S[Structured Event]
    S --> DB[(Database)]
    S --> R[Rule Engine]
    R -->|Suspicious| Q[AI Queue]
    Q --> AI[Gemini Analysis]
    AI --> AL[Email Alert]
```

## Dashboard information flow
```text
Database -> Summary API -> Dashboard
Database -> Events API -> Dashboard
Database -> Analysis API -> Dashboard
Database -> Alerts API -> Dashboard
```
