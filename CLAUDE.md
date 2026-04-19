# CLAUDE.md

## Project Overview

This repository contains a **JWT Security Lab** designed to demonstrate real-world vulnerabilities in JSON Web Token (JWT) implementations and how to properly secure them.

The project is split into two main parts:
- `vulnerable-api`: intentionally insecure implementations
- `secure-api`: hardened, production-grade implementations

The goal is to showcase both offensive (exploitation) and defensive (mitigation) skills.

---

## Core Principles

- No toy examples — everything should reflect realistic backend systems
- Clear separation between vulnerable and secure implementations
- Every vulnerability must be:
  - Reproducible
  - Explained
  - Fixed properly
- Code should remain simple and readable

---

## Vulnerabilities Covered

- alg=none bypass
- HS256 ↔ RS256 key confusion
- Weak secret brute-force
- kid header injection
- Missing claim validation (exp, iss, aud)

---

## Development Rules

- Use TypeScript for all backend code
- Avoid unnecessary libraries that abstract JWT internals
- Prefer explicit logic over “magic”
- Keep functions small and focused
- Validate all inputs explicitly

---

## Security Philosophy

This project follows a dual mindset:

### Offensive
Understand how attackers exploit misconfigurations:
- Trusting user-controlled headers
- Weak cryptographic practices
- Missing validation steps

### Defensive
Apply strict controls:
- Algorithm allowlisting
- Key management and rotation
- Full claim validation
- Secure defaults

---

## Running the Project

Use Docker:

```bash
docker-compose up --build