"""
paramiko_server.py
------------------
Custom Paramiko ServerInterface for the SSH Honeypot.

Improvements for realism:
- Accepts AFTER a random number of attempts (3–6), not always on attempt #2
- Adds a small random delay to mimic real server processing
- Logs every credential pair regardless of outcome
"""

import paramiko
import logging
import threading
import random
import time

logger = logging.getLogger("honeypot")

# Realistic: most SSH servers allow 3–6 attempts before auth succeeds
MIN_ATTEMPTS = 3
MAX_ATTEMPTS = 6


class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str):
        self.client_ip = client_ip
        self._auth_attempts = 0
        # Randomise how many failures before "success"
        self._accept_on = random.randint(MIN_ATTEMPTS, MAX_ATTEMPTS)
        self.shell_ready = threading.Event()

    def check_auth_password(self, username: str, password: str) -> int:
        self._auth_attempts += 1

        # Simulate server processing delay (0.5 – 2 s) so it feels real
        time.sleep(random.uniform(0.5, 2.0))

        logger.info(
            "AUTH_ATTEMPT | ip=%s | attempt=%d | username=%s | password=%s",
            self.client_ip, self._auth_attempts, username, password,
        )

        if self._auth_attempts <= self._accept_on - 1:
            return paramiko.AUTH_FAILED

        logger.info(
            "AUTH_SUCCESS  | ip=%s | username=%s | password=%s",
            self.client_ip, username, password,
        )
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel) -> bool:
        logger.info("SHELL_REQUEST | ip=%s", self.client_ip)
        self.shell_ready.set()
        return True

    def check_channel_exec_request(self, channel, command) -> bool:
        """Support 'ssh host cmd' style — log the command and set shell_ready."""
        logger.info("EXEC_REQUEST | ip=%s | cmd=%s", self.client_ip, command.decode("utf-8", errors="replace"))
        self.shell_ready.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height,
                                   pixelwidth, pixelheight, modes) -> bool:
        return True
