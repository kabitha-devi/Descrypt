"""DeScrypt Milestone 7 local quarantine service package."""

from descrypt.service.config import SERVICE_VERSION, ServiceConfig
from descrypt.service.main import create_app

__all__ = [
    "SERVICE_VERSION",
    "ServiceConfig",
    "create_app",
]
