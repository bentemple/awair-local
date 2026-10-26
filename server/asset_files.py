"""Small, explicit allowlist of the legacy R2 audio assets used by firmware."""

from pathlib import Path


ASSET_DIR = Path(__file__).resolve().parent / "assets" / "awair-r2" / "v3"
ASSET_PREFIX = "/v1beta1/assets/awair-r2/v3/"
ASSET_SHORT_PREFIX = "/s/"

# Exact case-sensitive names extracted from supported firmware images. Keep this
# allowlist explicit: the endpoint must never become a general file server.
ASSET_CONTENT_TYPES = {
    "Attention.mp3": "audio/mpeg",
    "Bamboo.mp3": "audio/mpeg",
    "Click.mp3": "audio/mpeg",
    "Confirm.mp3": "audio/mpeg",
    "Fade.mp3": "audio/mpeg",
    "Horn.mp3": "audio/mpeg",
    "Marimba.mp3": "audio/mpeg",
    "Notice.mp3": "audio/mpeg",
    "Open.mp3": "audio/mpeg",
    "Question.mp3": "audio/mpeg",
    "Ready.mp3": "audio/mpeg",
    "Rise.mp3": "audio/mpeg",
    "Stanby.mp3": "audio/mpeg",
    "Tap.mp3": "audio/mpeg",
    "Twinkle.mp3": "audio/mpeg",
    "Woodstick.mp3": "audio/mpeg",
    "anthem_usa.mid": "audio/midi",
    "daisyvoice.mid": "audio/midi",
    "kr_sound_test.mp3": "audio/mpeg",
    "mario1.mid": "audio/midi",
}


def read_r2_asset(url_path):
    """Return (bytes, MIME type) for an allowlisted original or short asset URL."""
    filename = None
    for prefix in (ASSET_PREFIX, ASSET_SHORT_PREFIX):
        if url_path.startswith(prefix):
            filename = url_path[len(prefix):]
            break
    if filename not in ASSET_CONTENT_TYPES:
        return None

    path = ASSET_DIR / filename
    # Resolve the final path and insist it remains a direct child of the bundled
    # asset directory, even if a local file is replaced with a symlink.
    try:
        resolved_dir = ASSET_DIR.resolve(strict=True)
        resolved_path = path.resolve(strict=True)
        if resolved_path.parent != resolved_dir or not resolved_path.is_file():
            return None
        body = resolved_path.read_bytes()
    except OSError:
        return None
    if not body:
        return None
    return body, ASSET_CONTENT_TYPES[filename]
