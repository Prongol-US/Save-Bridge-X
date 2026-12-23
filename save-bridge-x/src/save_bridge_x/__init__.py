"""save-bridge-x: Local Windows Xbox WGS cache inspector, safe backup utility, and Connected Storage client."""

from .backup import (
    BackupError,
    FileRecord,
    RestoreResult,
    SnapshotManifest,
    create_snapshot,
    restore_snapshot,
    sha256_file,
    verify_snapshot,
)
from .wgs_parser import (
    ContainerEntry,
    WgsIndex,
    WgsPackageLocation,
    WgsParseError,
    inspect_wgs_user_dir,
    parse_container_manifest,
    parse_containers_index,
    scan_wgs_packages,
)
from .xbox_client import (
    ConnectedStorageClient,
    DeviceCodePrompt,
    StorageResponse,
    TitleRecord,
    WriteConfirmationError,
    XboxAuthClient,
    XboxClientError,
    XboxPoPSigner,
    XboxSession,
    build_connected_storage_url,
    diagnose_status,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "BackupError",
    "FileRecord",
    "RestoreResult",
    "SnapshotManifest",
    "create_snapshot",
    "restore_snapshot",
    "sha256_file",
    "verify_snapshot",
    "ContainerEntry",
    "WgsIndex",
    "WgsPackageLocation",
    "WgsParseError",
    "inspect_wgs_user_dir",
    "parse_container_manifest",
    "parse_containers_index",
    "scan_wgs_packages",
    "ConnectedStorageClient",
    "DeviceCodePrompt",
    "StorageResponse",
    "TitleRecord",
    "WriteConfirmationError",
    "XboxAuthClient",
    "XboxClientError",
    "XboxPoPSigner",
    "XboxSession",
    "build_connected_storage_url",
    "diagnose_status",
]
