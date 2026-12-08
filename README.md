# yahoo-count

A small batch search counter, run on demand from GitHub Actions.

- Dispatch-only workflow (`.github/workflows/yahoo-count.yml`); no schedule, nothing is pushed.
- The batch arrives encrypted and the result is uploaded encrypted (1-day artifact). Nothing from either is printed in the logs.
- Limits: up to 10 items per dispatch, 300 items in any 24 hours, one polite request each, and a stop at the first refusal.

No licence is granted: all rights reserved. This README is a placeholder.
