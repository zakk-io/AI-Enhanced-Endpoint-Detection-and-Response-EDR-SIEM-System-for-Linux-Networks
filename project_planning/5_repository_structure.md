# Repository Structure

```text
project-root/
├── agent/
│   ├── src/
│   ├── include/
│   ├── config/
│   ├── tests/
│   └── Makefile
├── manager/
│   ├── app/
│   │   ├── api/
│   │   ├── models/
│   │   ├── services/
│   │   ├── workers/
│   │   ├── validators/
│   │   ├── normalizers/
│   │   ├── rules/
│   │   ├── alerts/
│   │   ├── ai/
│   │   ├── templates/
│   │   └── static/
│   ├── config/
│   ├── tests/
│   ├── migrations/
│   ├── requirements.txt
│   └── run.py
├── docs/
│   ├── architecture.md
│   ├── design.md
│   ├── database.md
│   ├── protocol.md
│   ├── milestones.md
│   └── defense-notes.md
├── deployment/
│   ├── docker-compose.yml
│   ├── env.example
│   └── nginx.conf
└── README.md
```

## Folder responsibilities
- agent: C endpoint collector
- manager: Python central server and APIs
- docs: project documentation
- deployment: environment and deployment assets

## Why this structure works
- clear separation of concerns
- easy to explain during defense
- supports future extension without becoming a microservice system
- fits a one-student build timeline
