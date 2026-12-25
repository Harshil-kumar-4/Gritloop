---
name: New Loophole Proposal (GL-XX)
about: Document a repeatable coding-agent shortcut or failure mode with behavioral + structural locks
title: "[GL-XX] Short loophole title"
labels: loophole, enhancement
---

## 1. Failure Mode

Describe what the coding agent did and the shortcut/incentive or trust-boundary gap that caused it.

## 2. Reproducible Symptom

Paste the minimal git diff, command, or log demonstrating the failure mode.

## 3. Proposed Behavioral Fix

Which persona(s) and checklist step should address this?

## 4. Proposed Structural Lock

What deterministic check (`diff_audit.py`, `command_guard.py`, `check_evidence.py`, CI gate, or sandbox boundary) should mechanically block it?
