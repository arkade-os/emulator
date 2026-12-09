#!/usr/bin/env bash
set -euo pipefail

REPO_MODULE=github.com/arkade-os/emulator
MODULES="pkg/arkade pkg/emulator pkg/client api-spec"
MAIN_BRANCH=master

usage() {
	cat <<EOF
Usage:
  $0 tag  <module> <version>   push the annotated tag <module>/<version>
  $0 bump <module> <version>   open a PR requiring <module>@<version> everywhere it is used

Modules: $MODULES
Version: vX.Y.Z or vX.Y.Z-rc.N

Patch release of arkade and emulator:
  $0 tag  pkg/arkade   v0.2.2
  $0 bump pkg/arkade   v0.2.2    # then merge the PR
  $0 tag  pkg/emulator v0.2.2
EOF
	exit 1
}

die() {
	echo "error: $*" >&2
	exit 1
}

confirm() {
	read -r -p "$1 [y/N] " answer
	[[ "$answer" == y || "$answer" == Y ]] || die "aborted"
}

latest_tag() {
	git tag -l "$1/v*" --sort=-v:refname | head -n 1
}

# Prints "<module> <version>" for every module of this repo that go.mod requires.
internal_requires() {
	grep -v '=>' "$1" |
		sed -nE "s#^[[:space:]]*(require[[:space:]]+)?$REPO_MODULE/([^[:space:]]+)[[:space:]]+(v[^[:space:]]+).*#\2 \3#p"
}

check_args() {
	[[ " $MODULES " == *" $1 "* ]] || die "unknown module '$1' (one of: $MODULES)"
	[[ "$2" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || die "invalid version '$2'"
}

check_clean_master() {
	[[ -z "$(git status --porcelain)" ]] || die "working tree is not clean"
	[[ "$(git rev-parse --abbrev-ref HEAD)" == "$MAIN_BRANCH" ]] || die "not on $MAIN_BRANCH"
	git fetch --tags --quiet origin
	[[ "$(git rev-parse HEAD)" == "$(git rev-parse "origin/$MAIN_BRANCH")" ]] ||
		die "$MAIN_BRANCH is not in sync with origin/$MAIN_BRANCH (git pull)"
}

cmd_tag() {
	local module=$1 version=$2 tag="$1/$2"
	check_args "$module" "$version"
	check_clean_master
	git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "tag $tag already exists"

	local dep dep_version dep_latest
	while read -r dep dep_version; do
		[[ -n "$dep" ]] || continue
		dep_latest=$(latest_tag "$dep")
		[[ "$dep/$dep_version" == "$dep_latest" ]] ||
			die "$module requires $dep $dep_version but the latest tag is $dep_latest: run '$0 bump $dep ${dep_latest#"$dep"/}' first"
	done < <(internal_requires "$module/go.mod")

	local previous
	previous=$(latest_tag "$module")
	echo "Changes in $module since ${previous:-the beginning}:"
	if [[ -n "$previous" ]]; then
		git log --oneline "$previous..HEAD" -- "$module"
	else
		git log --oneline -- "$module"
	fi
	echo
	confirm "Tag $(git rev-parse --short HEAD) as $tag and push it?"

	git tag -a "$tag" -m "$module $version"
	git push origin "$tag"
	echo "Pushed $tag. Check: GOPROXY=proxy.golang.org go list -m $REPO_MODULE/$module@$version"
}

cmd_bump() {
	local module=$1 version=$2 tag="$1/$2"
	check_args "$module" "$version"
	check_clean_master
	git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null || die "tag $tag is not pushed to origin"

	local name=${module##*/}
	local branch="bump-$name-$version" gomod dir updated=""
	git rev-parse -q --verify "refs/heads/$branch" >/dev/null && die "branch $branch already exists"
	git checkout -b "$branch"

	for gomod in go.mod */go.mod pkg/*/go.mod; do
		[[ -f "$gomod" ]] || continue
		internal_requires "$gomod" | grep -q "^$module " || continue
		dir=$(dirname "$gomod")
		(cd "$dir" && go mod edit -require="$REPO_MODULE/$module@$version" && go mod tidy)
		updated="$updated $gomod"
	done
	[[ -n "$updated" ]] || die "no go.mod requires $module"
	[[ -n "$(git status --porcelain)" ]] || die "every go.mod already requires $module $version"

	make test

	local title="Bump emulator $name dependency to $version"
	git status --short
	confirm "Commit, push $branch and open the PR '$title'?"
	git add -A
	git commit -m "$title"
	git push -u origin "$branch"
	gh pr create --base "$MAIN_BRANCH" --title "$title" --body "Requires \`$REPO_MODULE/$module $version\` in:$(printf '\n- `%s`' $updated)"
}

cd "$(git rev-parse --show-toplevel)"
[[ $# -eq 3 ]] || usage
case "$1" in
tag) cmd_tag "$2" "$3" ;;
bump) cmd_bump "$2" "$3" ;;
*) usage ;;
esac
