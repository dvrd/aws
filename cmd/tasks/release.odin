package main

import "core:fmt"
import "core:strconv"
import "core:strings"

// Semantic versions from Conventional Commits. The version follows from the commit
// subjects since the last vX.Y.Z tag:
//
//   type!: or a "BREAKING CHANGE:" footer   major
//   feat: or feat(scope):                   minor
//   anything else                           patch
//
// Before v1 a breaking change bumps the minor version. .github/workflows/release.yml
// applies the same rules when develop merges into main; v1.0.0 is cut by changing
// the rule in both places.
Version :: struct {
	major, minor, patch: int,
}

Bump :: enum {
	Patch,
	Minor,
	Major,
}

// vX.Y.Z with no leading zeros and nothing after.
version_parse :: proc(tag: string) -> (version: Version, ok: bool) {
	if !strings.has_prefix(tag, "v") {
		return {}, false
	}
	parts := strings.split(tag[1:], ".")
	if len(parts) != 3 {
		return {}, false
	}
	numbers: [3]int
	for part, index in parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return {}, false
		}
		for character in part {
			if character < '0' || character > '9' {
				return {}, false
			}
		}
		numbers[index] = strconv.parse_int(part, 10) or_return
	}
	return {numbers[0], numbers[1], numbers[2]}, true
}

version_less :: proc(a, b: Version) -> bool {
	if a.major != b.major {
		return a.major < b.major
	}
	if a.minor != b.minor {
		return a.minor < b.minor
	}
	return a.patch < b.patch
}

// The type of a Conventional Commit subject, and whether it is marked breaking:
// "feat(scope)!: text" is ("feat", true).
// The header ends at the first colon outside the scope, so "feat(api:v2): x" has
// the scope "api:v2", as in .github/workflows/release.yml.
subject_type :: proc(subject: string) -> (type: string, breaking: bool, ok: bool) {
	colon, depth := -1, 0
	for character, index in subject {
		if character == '(' {
			depth += 1
		} else if character == ')' {
			depth -= 1
		} else if character == ':' && depth == 0 {
			colon = index
			break
		}
	}
	if colon < 1 {
		return "", false, false
	}
	head := subject[:colon]
	if strings.has_suffix(head, "!") {
		breaking = true
		head = head[:len(head) - 1]
	}
	if open := strings.index_byte(head, '('); open >= 0 {
		scope := head[open:]
		if len(scope) < 3 || scope[len(scope) - 1] != ')' || strings.contains_any(scope[1:len(scope) - 1], "()") {
			return "", false, false
		}
		head = head[:open]
	}
	if head == "" {
		return "", false, false
	}
	for character, index in head {
		letter := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
		if !letter && (index == 0 || !(character >= '0' && character <= '9') && character != '-') {
			return "", false, false
		}
	}
	return head, breaking, true
}

bump_of :: proc(subjects: []string, bodies: string) -> Bump {
	bump := Bump.Patch
	for subject in subjects {
		type, breaking, conventional := subject_type(subject)
		if !conventional {
			continue
		}
		if breaking {
			return .Major
		}
		if type == "feat" {
			bump = .Minor
		}
	}
	for line in strings.split_lines(bodies) {
		if strings.has_prefix(line, "BREAKING CHANGE:") || strings.has_prefix(line, "BREAKING-CHANGE:") {
			return .Major
		}
	}
	return bump
}

version_next :: proc(version: Version, bump: Bump) -> Version {
	switch bump {
	case .Major:
		return {version.major + 1, 0, 0}
	case .Minor:
		return {version.major, version.minor + 1, 0}
	case .Patch:
		return {version.major, version.minor, version.patch + 1}
	}
	return version
}

// The bump a release applies. Before v1 a breaking change is held to minor.
release_bump :: proc(latest: Version, bump: Bump) -> Bump {
	if latest.major > 0 {
		return bump
	}
	return .Minor if bump == .Major else bump
}

Plan :: struct {
	previous: string, // "" before the first release
	next:     string,
	bump:     Bump, // what the commits ask for
	applied:  Bump, // what the release applies
	latest:   Version,
	subjects: []string,
}

release_plan :: proc() -> (plan: Plan, ok: bool) {
	tags, code := output({"git", "tag", "--merged", "HEAD"})
	if code != 0 {
		return {}, false
	}
	latest: Version
	for tag in strings.split_lines(tags) {
		version, valid := version_parse(tag)
		if valid && (plan.previous == "" || version_less(latest, version)) {
			latest, plan.previous = version, tag
		}
	}
	range := "HEAD" if plan.previous == "" else fmt.aprintf("%s..HEAD", plan.previous)
	subjects, subjects_code := output({"git", "log", "--reverse", "--format=%s", range})
	bodies, bodies_code := output({"git", "log", "--format=%b", range})
	if subjects_code != 0 || bodies_code != 0 {
		return {}, false
	}
	listed := make([dynamic]string)
	for subject in strings.split_lines(subjects) {
		if subject != "" {
			append(&listed, subject)
		}
	}
	plan.subjects = listed[:]
	plan.bump = bump_of(plan.subjects, bodies)
	plan.latest = latest
	plan.applied = release_bump(latest, plan.bump)
	next := version_next(latest, plan.applied)
	plan.next = fmt.aprintf("v%d.%d.%d", next.major, next.minor, next.patch)
	return plan, true
}

// Prints the plan. False when there is nothing to release.
plan_print :: proc(plan: Plan) -> bool {
	if len(plan.subjects) == 0 {
		fmt.printf("%s is the current release; nothing has been committed since.\n", plan.previous)
		return false
	}
	names := [Bump]string {
		.Patch = "patch",
		.Minor = "minor",
		.Major = "major",
	}
	reason := names[plan.applied]
	if plan.applied != plan.bump {
		reason = "minor: breaking changes bump the minor version before v1"
	}
	fmt.printf(
		"Last release: %s\nNext release: %s (%s, %d commit(s))\n",
		plan.previous if plan.previous != "" else "none",
		plan.next,
		reason,
		len(plan.subjects),
	)
	for subject in plan.subjects {
		fmt.printf("  %s\n", subject)
	}
	return true
}

version_command :: proc(arguments: []string) -> int {
	if len(arguments) > 0 {
		fail("unknown option: %s", arguments[0])
		return 64
	}
	plan, planned := release_plan()
	if !planned {
		return fail("cannot read the Git history")
	}
	plan_print(plan)
	return 0
}
