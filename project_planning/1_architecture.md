# Architecture Overview

## Project goal
Build a realistic, demo-friendly security monitoring platform for Linux endpoints that:
- collects security-relevant logs from one or more endpoints,
- forwards them to a central manager,
- normalizes and stores them,
- analyzes suspicious events with an LLM-based security analyst,
- sends email alerts for likely threats,
- presents a simple dashboard for monitoring and demo.

## Why the central manager comes first
The central manager defines:
- message format
- database schema
- validation rules
- rule engine inputs
- AI analysis workflow
- alert workflow
- dashboard data model

Building the manager first prevents rework in the endpoint agent.

## System architecture
Endpoint Agent (C) -> Central Manager (Python) -> SQLite DB -> Rule Engine -> AI Analysis -> Email Alerts -> Dashboard APIs

## Components
### 1. Endpoint Agent
- Watches Linux logs in real time
- Sends only new lines
- Uses minimal CPU and memory
- Reconnects if manager is unavailable

### 2. Central Manager
- Accepts multiple TCP connections
- Validates payloads
- Normalizes events
- Stores events
- Triggers rules and AI analysis
- Exposes dashboard APIs

### 3. Database
- Stores agents, events, analysis results, and alerts
- Keeps historical evidence for defense and reporting

### 4. Rule Engine
- Applies cheap detection logic before AI
- Reduces false positives and API cost

### 5. AI Analysis Service
- Sends suspicious batches to Gemini
- Forces structured JSON response
- Produces threat level and recommended action

### 6. Alert Engine
- Sends email notifications
- Records delivery status

### 7. Dashboard
- Shows recent events, alerts, agent status, and threat summaries

## Key design principles
- Simplicity over enterprise complexity
- Linux-first assumptions
- Modular code
- Clean separation of concerns
- Easy to defend in a final-year presentation
- Realistic enough to demo with simulated log attacks

## Non-goals
- No Windows agent in the first version
- No kernel driver
- No deep learning training pipeline
- No distributed microservices
- No packet-level IDS
