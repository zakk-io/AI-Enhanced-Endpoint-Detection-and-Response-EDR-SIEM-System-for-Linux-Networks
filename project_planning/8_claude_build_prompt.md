# Claude Build Prompt

Use this prompt after approving the architecture and planning documents.

```markdown
You are a Senior Security Architect and Senior Backend Engineer.

Build Milestone 1: Central Manager Foundation for my final year project.

Project:
AI-Enhanced Endpoint Detection and Response (EDR) System for Linux Networks

Important:
- Do NOT build the endpoint agent yet.
- Focus only on the central manager foundation.
- Use Python 3.12, Flask, SQLAlchemy, and SQLite.
- Make the code modular and production-quality.
- Keep it realistic for a final-year project.

Requirements:
1. Create the full repository structure for the manager.
2. Use an application factory pattern.
3. Add configuration management.
4. Add structured logging.
5. Add SQLAlchemy initialization.
6. Add a health check endpoint.
7. Add placeholders for future modules:
   - validators
   - normalizers
   - rules
   - ai
   - alerts
   - workers
8. Include a clear README section explaining how to run the manager.
9. Output every file one by one with full code blocks.
10. Include setup and run instructions.

Do not add unnecessary complexity.
Prioritize clarity, maintainability, and defense-readiness.
```
