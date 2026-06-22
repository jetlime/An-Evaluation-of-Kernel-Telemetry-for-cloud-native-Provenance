#!/bin/bash
# gen_www.sh <docroot> <uris.txt>: materialise a static docroot for the eaudit
# httperf workload. eaudit's run_httperf replays the 157 URIs in uris.txt against
# an nginx server; the original content (PDFs/images at seclab.cs.sunysb.edu) is
# offline, so we generate a placeholder file at each URI path so nginx actually
# reads and sends bytes (the server-side open/read/sendfile work the provenance
# tools capture and whose cost the overhead measurement reflects). File sizes are
# chosen by extension to roughly match the original mix (big PDFs, medium images,
# small HTML) so the per-request I/O is representative rather than uniform.
set -eu

docroot="${1:?usage: gen_www.sh <docroot> <uris.txt>}"
uris="${2:?usage: gen_www.sh <docroot> <uris.txt>}"

size_for() { # bytes, by file extension
	case "${1##*.}" in
	pdf) echo 262144 ;;   # 256K — the bulk of uris.txt are PDFs
	jpg | jpeg | png | gif) echo 131072 ;; # 128K images
	html | htm) echo 8192 ;;                # 8K pages
	*) echo 32768 ;;                        # 32K default
	esac
}

mkdir -p "$docroot"
n=0
while IFS= read -r uri; do
	[ -n "$uri" ] || continue
	# Strip any leading slash; place under docroot, creating parent dirs.
	rel="${uri#/}"
	dest="$docroot/$rel"
	mkdir -p "$(dirname "$dest")"
	head -c "$(size_for "$rel")" /dev/zero >"$dest"
	n=$((n + 1))
done <"$uris"
echo "gen_www: wrote $n files under $docroot"
