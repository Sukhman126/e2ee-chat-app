"""
client/ui/chat_cli.py

Terminal chat UI built with `rich`. This layer knows nothing about the
network or crypto internals directly -- it is wired up by client/app.py,
which passes it a ChatSocketClient and crypto callbacks. Its only job is
presentation: a live-updating conversation panel, status messages, and
a prompt for typing new messages.
"""

import logging
import threading
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.live import Live
from rich.table import Table
from rich import box

logger = logging.getLogger(__name__)


class ChatCLI:
    """
    A simple scrolling chat view:
      - Incoming/outgoing plaintext messages are rendered in a panel.
      - System notices (join/leave, errors) render in a muted style.
      - A raw ciphertext preview is shown for each sent/received message
        so the demo can visually contrast "what I typed" vs "what went
        over the wire" -- reinforcing the E2EE guarantee live.
    """

    def __init__(self, my_username: str, peer_username: str):
        self.console = Console()
        self.my_username = my_username
        self.peer_username = peer_username
        self._messages: list[dict] = []   # {who, text, style, meta}
        self._lock = threading.Lock()

    # -- rendering ------------------------------------------------------------

    def _render(self) -> Panel:
        table = Table.grid(expand=True, padding=(0, 1))
        table.add_column(justify="left", ratio=1)

        with self._lock:
            for m in self._messages[-200:]:
                ts = datetime.fromtimestamp(m["ts"]).strftime("%H:%M:%S")
                if m["kind"] == "system":
                    line = Text(f"  [{ts}] {m['text']}", style="dim italic yellow")
                elif m["kind"] == "error":
                    line = Text(f"  [{ts}] ⚠ {m['text']}", style="bold red")
                elif m["kind"] == "self":
                    line = Text(f"{ts} {self.my_username} (you): ", style="bold green")
                    line.append(m["text"], style="green")
                    table.add_row(line)
                    if m.get("cipher_preview"):
                        cline = Text(f"        ↳ wire ciphertext: {m['cipher_preview']}", style="dim cyan")
                        table.add_row(cline)
                    continue
                else:  # peer
                    line = Text(f"{ts} {self.peer_username}: ", style="bold magenta")
                    line.append(m["text"], style="white")
                    table.add_row(line)
                    if m.get("cipher_preview"):
                        cline = Text(f"        ↳ wire ciphertext: {m['cipher_preview']}", style="dim cyan")
                        table.add_row(cline)
                    continue
                table.add_row(line)

        return Panel(
            table,
            title=f"[bold]🔒 E2EE Chat — {self.my_username} ↔ {self.peer_username}[/bold]",
            subtitle="[dim]RSA-4096 + AES-256-GCM · server relays ciphertext only[/dim]",
            border_style="cyan",
            box=box.ROUNDED,
        )

    def print_banner(self):
        self.console.print(Panel.fit(
            "[bold cyan]End-to-End Encrypted Chat Client[/bold cyan]\n"
            "[dim]RSA-4096 key exchange · AES-256-GCM message encryption\n"
            "Server and network attackers see ciphertext only.[/dim]",
            border_style="cyan",
        ))

    def refresh(self):
        """Re-print the current message log (used outside Live context)."""
        self.console.clear()
        self.console.print(self._render())

    # -- message log mutation ---------------------------------------------------

    def add_self_message(self, text: str, ts: float, cipher_preview: str = ""):
        with self._lock:
            self._messages.append({
                "kind": "self", "text": text, "ts": ts, "cipher_preview": cipher_preview,
            })
        self.refresh()

    def add_peer_message(self, text: str, ts: float, cipher_preview: str = ""):
        with self._lock:
            self._messages.append({
                "kind": "peer", "text": text, "ts": ts, "cipher_preview": cipher_preview,
            })
        self.refresh()

    def add_system(self, text: str, ts: float):
        with self._lock:
            self._messages.append({"kind": "system", "text": text, "ts": ts})
        self.refresh()

    def add_error(self, text: str, ts: float):
        with self._lock:
            self._messages.append({"kind": "error", "text": text, "ts": ts})
        self.refresh()

    # -- input --------------------------------------------------------------

    def prompt_message(self) -> str:
        """Blocking prompt for the next outgoing message (runs on main thread)."""
        return self.console.input("[bold green]> [/bold green]")
