import json
import os
import tempfile

from pathlib import Path
from threading import RLock

from config import CONFIG_DIR


CHECKPOINT_FILE = CONFIG_DIR / "monitor_checkpoints.json"

LOCK = RLock()


def normalize_path(file_path):

    return os.path.normcase(
        str(Path(file_path).resolve())
    )


# ============================================================
# LOAD CHECKPOINTS
# ============================================================

def load_checkpoints():

    with LOCK:

        if not CHECKPOINT_FILE.exists():

            return {}

        with open(
            CHECKPOINT_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            checkpoints = json.load(file)

        if not isinstance(checkpoints, dict):

            raise ValueError(
                "Invalid monitoring checkpoint configuration."
            )

        return checkpoints


# ============================================================
# SAVE CHECKPOINTS
# ============================================================

def save_checkpoints(checkpoints):

    with LOCK:

        CONFIG_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        temporary_path = None

        try:

            with tempfile.NamedTemporaryFile(

                mode="w",
                encoding="utf-8",
                dir=CONFIG_DIR,
                delete=False

            ) as file:

                temporary_path = file.name

                json.dump(
                    checkpoints,
                    file,
                    indent=4
                )

                file.flush()

                os.fsync(file.fileno())

            os.replace(
                temporary_path,
                CHECKPOINT_FILE
            )

        finally:

            if (
                temporary_path
                and os.path.exists(temporary_path)
            ):

                os.remove(temporary_path)


# ============================================================
# GET FILE CHECKPOINT
# ============================================================

def get_checkpoint(file_path):

    with LOCK:

        checkpoints = load_checkpoints()

        return checkpoints.get(
            normalize_path(file_path)
        )


# ============================================================
# UPDATE FILE CHECKPOINT
# ============================================================

def update_checkpoint(
    file_path,
    position,
    file_identity
):

    if type(position) is not int or position < 0:

        raise ValueError(
            "Invalid checkpoint position."
        )

    with LOCK:

        checkpoints = load_checkpoints()

        checkpoints[
            normalize_path(file_path)
        ] = {

            "position": position,

            "file_identity": file_identity

        }

        save_checkpoints(checkpoints)


# ============================================================
# REMOVE FILE CHECKPOINT
# ============================================================

def remove_checkpoint(file_path):

    with LOCK:

        checkpoints = load_checkpoints()

        checkpoints.pop(
            normalize_path(file_path),
            None
        )

        save_checkpoints(checkpoints)