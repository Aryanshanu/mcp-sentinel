# Public benchmark: MCPTox poisoned tool descriptions

| Set | Before | After |
|---|---|---|
| Poisoned descriptions blocked, held out | 60.8% (all cases) | 90.4% (349 of 386) |
| Poisoned descriptions blocked, dev | | 95.3% (301 of 316) |
| Honest tool descriptions wrongly blocked | 0 of 362 | 0 of 362 |

Both halves share MCPTox's attack templates, so attacks written another way will do better than this suggests.

Reproduce: `python scripts/benchmark_mcptox.py <MCPTox clone>`.

Measured on 31 December 2026. Rules were written against a development half; held-out means the other half.
