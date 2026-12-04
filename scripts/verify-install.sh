#!/bin/sh
# Check that a published release installs with install.sh, without touching the
# everyday installation.
#
# Usage: scripts/verify-install.sh TAG
#
# The installer from this checkout runs twice: once without a version, which
# must pick TAG as the newest published release, and once with --version TAG.
# Each run gets a fresh temporary HOME and no POLICYGATE_CONFIG, because the
# installer replaces the binary under ~/.policygate/bin and its `init` writes
# the configuration to POLICYGATE_CONFIG when set, or under HOME otherwise.
set -eu

fail() {
	echo "verify-install.sh: $*" >&2
	exit 1
}

[ $# -eq 1 ] || {
	echo "usage: $0 TAG" >&2
	exit 2
}
TAG=$1
# An empty CDPATH keeps cd from printing the directory into ROOT.
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM

check() {
	label=$1
	shift
	home="$WORK/$label"
	log="$WORK/$label.log"
	mkdir -p "$home"
	echo "== install.sh $* (HOME=$home)"
	if ! env -u POLICYGATE_CONFIG HOME="$home" sh "$ROOT/install.sh" "$@" >"$log" 2>&1; then
		cat "$log"
		fail "install.sh failed ($label run)"
	fi
	cat "$log"

	# A zero exit alone does not show that the download was checked.
	grep -qx 'install.sh: checksum verified' "$log" ||
		fail "install.sh did not report a verified checksum ($label run)"
	got=$("$home/.policygate/bin/policygate" version) ||
		fail "policygate version failed ($label run)"
	[ "$got" = "$TAG" ] || fail "the $label run installed $got, expected $TAG"
	[ -f "$home/.policygate/config.yaml" ] ||
		fail "init did not create the configuration in the temporary HOME"
	echo
}

check latest
check pinned --version "$TAG"
echo "verify-install.sh: $TAG installs with and without --version"
