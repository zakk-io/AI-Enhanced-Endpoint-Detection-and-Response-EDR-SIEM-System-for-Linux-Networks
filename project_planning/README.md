# AI-Enhanced Endpoint Detection and Response (EDR) / SIEM System for Linux Networks

This pack contains the planning documents for the project. It is meant to be handed to Claude AI to implement the system in code.

## Included
- Architecture overview
- Design documents
- Database design
- Diagrams
- Repository structure
- Communication protocol
- Milestone plan
- Claude build prompt

## Intended development order
1. Central Manager Server
2. Database layer
3. TCP receiver and validation
4. Rule engine
5. AI analysis service
6. Alerting
7. Dashboard APIs
8. Endpoint agent in C
9. Integration and testing

## Recommended scope
- Linux-first
- Single manager server
- SQLite for development
- Flask for backend management
- Gemini API for AI analysis
- C endpoint agent using inotify and TCP sockets
