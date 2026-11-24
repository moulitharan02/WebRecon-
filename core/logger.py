"""ReconForge v5.0 - Structured & Colored Logging System."""

import logging
import os
import sys
from typing import Optional

# ANSI Color Codes
RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[1;31m"
GREEN = "\033[1;32m"
YELLOW = "\033[1;33m"
BLUE = "\033[1;34m"
PURPLE = "\033[1;35m"
CYAN = "\033[1;36m"
WHITE = "\033[1;37m"


class ColoredFormatter(logging.Formatter):
    """Custom formatter with ReconForge terminal styling."""

    FORMAT_STR = "%(asctime)s [%(levelname)s] %(message)s"
    DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

    LEVEL_COLORS = {
        logging.DEBUG: PURPLE,
        logging.INFO: BLUE,
        logging.WARNING: YELLOW,
        logging.ERROR: RED,
        logging.CRITICAL: f"{BOLD}{RED}",
    }

    LEVEL_BADGES = {
        logging.DEBUG: "[DEBUG]",
        logging.INFO: f"{BLUE}[INFO]{RESET}",
        logging.WARNING: f"{YELLOW}[⚠ WARN]{RESET}",
        logging.ERROR: f"{RED}[✗ ERROR]{RESET}",
        logging.CRITICAL: f"{BOLD}{RED}[💥 CRITICAL]{RESET}",
    }

    def __init__(self, colorize: bool = True):
        super().__init__(fmt=self.FORMAT_STR, datefmt=self.DATE_FORMAT)
        self.colorize = colorize

    def format(self, record: logging.LogRecord) -> str:
        if not self.colorize:
            return super().format(record)

        badge = self.LEVEL_BADGES.get(record.levelno, f"[{record.levelname}]")
        timestamp = self.formatTime(record, self.datefmt)
        msg = record.getMessage()

        # Prefix styling
        return f"{WHITE}{timestamp}{RESET} {badge} {msg}"


_logger_instance: Optional[logging.Logger] = None


def setup_logger(
    name: str = "ReconForge",
    log_file: Optional[str] = None,
    level: str = "INFO",
    colorize: bool = True,
) -> logging.Logger:
    """Initializes and returns the singleton ReconForge logger."""
    global _logger_instance

    logger = logging.getLogger(name)
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    logger.handlers.clear()

    # Console Handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(numeric_level)
    console_handler.setFormatter(ColoredFormatter(colorize=colorize))
    logger.addHandler(console_handler)

    # File Handler
    if log_file:
        expanded_path = os.path.expanduser(log_file)
        os.makedirs(os.path.dirname(expanded_path), exist_ok=True)
        file_handler = logging.FileHandler(expanded_path, mode="a", encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)  # Always log debug to file
        file_formatter = logging.Formatter(
            "[%(asctime)s] [%(levelname)s] [%(filename)s:%(lineno)d] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

    logger.propagate = False
    _logger_instance = logger
    return logger


def get_logger() -> logging.Logger:
    """Retrieves the global logger instance or initializes a default."""
    global _logger_instance
    if _logger_instance is None:
        return setup_logger()
    return _logger_instance
