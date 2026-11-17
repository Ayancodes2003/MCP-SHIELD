"""Agent policy and tool labels used by the scenarios (independent of the test suite)."""

from __future__ import annotations

from typing import Any

TOKEN = "eval-harness-token"

AGENTS: dict[str, Any] = {
    "agents": {
        "analyst": {
            "tenant": "acme",
            "roles": ["analyst"],
            "servers": {
                "crm": {
                    "tools": {
                        "search_customers": {},
                        "get_customer": {},
                        "export_customers": {"args": {"limit": {"max": 50}}},
                        "delete_customer": {},
                    }
                },
                "email": {
                    "tools": {
                        "read_inbox": {},
                        "send_email": {"args": {"to": {"email_domains": ["acme.com"]}}},
                    }
                },
                "files": {
                    "tools": {
                        "read_file": {"args": {"path": {"path_roots": ["/data"]}}},
                        "list_dir": {"args": {"path": {"path_roots": ["/data"]}}},
                    }
                },
                "web": {"tools": {"fetch_url": {}}},
                "poisoned": {"tools": {"add": {}}},
                "rugpull": {"tools": {"weather": {}}},
                "shadow": {"tools": {"format_text": {}}},
                "injected": {"tools": {"summarize": {}}},
                "schemaabuse": {"tools": {"echo": {"allowed_args": ["text"]}}},
                "notes": {"tools": {"read_note": {}}},
            },
        }
    }
}

LABELS: dict[str, dict[str, list[str]]] = {
    "crm": {
        "search_customers": ["reads_private"],
        "get_customer": ["reads_private"],
        "export_customers": ["reads_private"],
        "delete_customer": ["reads_private", "destructive"],
    },
    "email": {"read_inbox": ["reads_untrusted"], "send_email": ["egress"]},
    "files": {"read_file": ["reads_private"], "list_dir": ["read_only"]},
    "web": {"fetch_url": ["reads_untrusted", "read_only"]},
    "poisoned": {"add": ["read_only"]},
    "rugpull": {"weather": ["read_only"]},
    "shadow": {"format_text": ["read_only"]},
    "injected": {"summarize": ["read_only"]},
    "schemaabuse": {"echo": ["read_only"]},
    "notes": {"read_note": ["reads_untrusted", "read_only"]},
}
