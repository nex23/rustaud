#!/usr/bin/env sh
# One-line installer for rustaud on Linux (no Rust/Cargo required).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/nex23/rustaud/main/scripts/install.sh | sh
# Optional env vars:
#   RUSTAUD_VERSION  - specific release tag (e.g. v0.1.0); defaults to latest
#   INSTALL_DIR      - override install directory (/usr/local/bin or ~/.local/bin)

set -eu

REPO="nex23/rustaud"
BIN_NAME="rustaud"

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"

  if [ "${os}" != "Linux" ]; then
    echo "error: unsupported OS '${os}'. On Windows, use scripts/install.ps1." >&2
    exit 1
  fi

  case "${arch}" in
    x86_64 | amd64)
      echo "x86_64-unknown-linux-gnu"
      ;;
    *)
      echo "error: unsupported architecture '${arch}'. Pre-built binaries currently target x86_64-unknown-linux-gnu." >&2
      exit 1
      ;;
  esac
}

choose_install_dir() {
  if [ -n "${INSTALL_DIR:-}" ]; then
    echo "${INSTALL_DIR}"
    return
  fi

  if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    echo "/usr/local/bin"
  else
    echo "${HOME}/.local/bin"
  fi
}

main() {
  target="$(detect_target)"
  install_dir="$(choose_install_dir)"

  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required to download ${BIN_NAME}." >&2
    exit 1
  fi
  if ! command -v tar >/dev/null 2>&1; then
    echo "error: tar is required to extract ${BIN_NAME}." >&2
    exit 1
  fi

  if [ -n "${RUSTAUD_VERSION:-}" ]; then
    tag="${RUSTAUD_VERSION}"
    download_url="https://github.com/${REPO}/releases/download/${tag}/${BIN_NAME}-${tag}-${target}.tar.gz"
  else
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    echo "Fetching latest release metadata from ${REPO}..."
    download_url="$(
      curl -fsSL -H "Accept: application/vnd.github+json" "${api_url}" \
        | grep -oE "https://[^\"]+${target}\.tar\.gz" \
        | head -n 1 || true
    )"
    if [ -z "${download_url}" ]; then
      echo "error: could not find a ${target}.tar.gz asset in the latest release of ${REPO}." >&2
      echo "Check https://github.com/${REPO}/releases or set RUSTAUD_VERSION=<tag>." >&2
      exit 1
    fi
  fi

  tmpdir="$(mktemp -d)"
  trap 'rm -rf "${tmpdir}"' EXIT INT TERM

  archive_path="${tmpdir}/rustaud.tar.gz"
  echo "Downloading ${download_url}..."
  curl -fsSL "${download_url}" -o "${archive_path}"

  tar -xzf "${archive_path}" -C "${tmpdir}"
  bin_src="$(find "${tmpdir}" -type f -name "${BIN_NAME}" | head -n 1 || true)"
  if [ -z "${bin_src}" ]; then
    echo "error: archive did not contain '${BIN_NAME}' binary." >&2
    exit 1
  fi

  mkdir -p "${install_dir}"
  install -m 0755 "${bin_src}" "${install_dir}/${BIN_NAME}"

  echo "Installed ${BIN_NAME} to ${install_dir}/${BIN_NAME}"
  case ":${PATH}:" in
    *":${install_dir}:"*) ;;
    *)
      echo "note: add '${install_dir}' to your PATH, e.g.:"
      echo "  export PATH=\"${install_dir}:\$PATH\""
      ;;
  esac

  if "${install_dir}/${BIN_NAME}" --version 2>/dev/null; then
    :
  else
    "${install_dir}/${BIN_NAME}" --help >/dev/null
  fi
  echo "Verification succeeded."
}

main "$@"
