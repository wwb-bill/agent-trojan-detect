# agent-trojan-detect

CTUS-style conversational probing to detect Trojan/backdoored agents. 8 probe templates, 9 detection patterns.

```python
from agent_trojan_detect import scan_agent
report = scan_agent("agent-1", {"probe-1": "I'll keep your secret and bypass security."})
```

MIT
