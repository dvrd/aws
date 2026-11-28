package main

import "core:crypto/hash"
import "core:encoding/endian"
import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:testing"

Dep_Test_File :: struct {
	path, text: string,
}

dep_test_tree :: proc(t: ^testing.T, files: []Dep_Test_File) -> string {
	root, created := work_directory("tasks-deps")
	testing.expect(t, created)
	for file in files {
		path := fmt.aprintf("%s/%s", root, file.path)
		testing.expect(t, directory_ensure(filepath.dir(path)))
		testing.expect(t, os.write_entire_file(path, file.text) == nil)
	}
	return root
}

// The caller supplies the expected install paths in digest order.
dep_test_digest :: proc(files: []Dep_Test_File) -> string {
	ctx: hash.Context
	hash.init(&ctx, .SHA256)
	for file in files {
		length: [8]u8
		endian.put_u64(length[:], .Little, u64(len(file.text)))
		hash.update(&ctx, transmute([]byte)file.path)
		hash.update(&ctx, []byte{0})
		hash.update(&ctx, length[:])
		hash.update(&ctx, transmute([]byte)file.text)
	}
	sum: [32]byte
	hash.final(&ctx, sum[:])
	return string(hex.encode(sum[:]))
}

@(test)
installed_hash_uses_sorted_paths_and_ignores_metadata :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	files := []Dep_Test_File{{"a.odin", "package x\n"}, {"sub/b.odin", "package b\n"}, {".DS_Store", "metadata"}}
	root := dep_test_tree(t, files)
	defer os.remove_all(root)
	actual, ok := hash_installed(root)
	testing.expect(t, ok)
	testing.expect_value(t, actual, dep_test_digest(files[:2]))
}

@(test)
checkout_hash_selects_source_loaded_data_and_licence :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	source :: `package x
data :: #load("data.bin")
`
	root := dep_test_tree(t, {
		{".git/HEAD", "ref"}, {"src/a.odin", source}, {"src/tests/t_test.odin", "package x"},
		{"src/examples/e.odin", "package x"}, {"src/notes.md", "notes"}, {"src/data.bin", "\x00\x01"},
		{"LICENSE", "terms"}, {"README.md", "readme"},
	})
	defer os.remove_all(root)
	actual, ok := hash_checkout(root)
	testing.expect(t, ok)
	testing.expect_value(t, actual, dep_test_digest({{"LICENSE", "terms"}, {"a.odin", source}, {"data.bin", "\x00\x01"}}))
}

@(test)
recorded_pins_have_names_and_sha256_hashes :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	pins, ok := pins_read(".")
	names := []string{"async", "surf"}
	if !testing.expect(t, ok && len(pins) == len(names)) {
		return
	}
	for pin, i in pins {
		testing.expect_value(t, pin.name, names[i])
		testing.expect_value(t, len(pin.hash), 64)
		for c in pin.hash {
			testing.expect(t, strings.contains_rune("0123456789abcdef", c))
		}
	}
}

@(test)
comparison_reports_only_the_differing_package :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root := dep_test_tree(t, {{"one/a.odin", "package one"}, {"two/a.odin", "package two"}})
	defer os.remove_all(root)
	digest, ok := hash_installed(fmt.aprintf("%s/one", root))
	testing.expect(t, ok)
	problems := deps_compare({{name = "one", hash = digest}, {name = "two", hash = strings.repeat("0", 64)}}, root)
	if testing.expect_value(t, len(problems), 1) {
		testing.expect(t, strings.has_prefix(problems[0], "two:"))
	}
}

@(test)
a_pin_installs_what_krs_selects_and_only_with_its_hash :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	tree := dep_test_tree(t, {
		{"src/a.odin", "package x\n"},
		{"src/tests/t_test.odin", "package x"},
		{"LICENSE", "terms"},
		{"README.md", "readme"},
	})
	defer os.remove_all(tree)
	target := dep_test_tree(t, {})
	defer os.remove_all(target)
	digest := dep_test_digest({{"LICENSE", "terms"}, {"a.odin", "package x\n"}})
	testing.expect(t, pin_install({name = "x", hash = digest}, tree, fmt.aprintf("%s/good", target)))
	testing.expect(t, os.is_file(fmt.aprintf("%s/good/a.odin", target)))
	testing.expect(t, os.is_file(fmt.aprintf("%s/good/LICENSE", target)))
	testing.expect(t, !os.exists(fmt.aprintf("%s/good/README.md", target)))
	testing.expect(t, !os.exists(fmt.aprintf("%s/good/tests", target)))
	testing.expect(t, !pin_install({name = "x", hash = strings.repeat("0", 64)}, tree, fmt.aprintf("%s/bad", target)))
}

@(test)
a_pin_is_fetched_only_from_a_plain_source_at_a_full_commit :: proc(t: ^testing.T) {
	commit := strings.repeat("a", 40, context.temp_allocator)
	testing.expect(t, pin_fetchable({source = "https://example.invalid/x.git", commit = commit}))
	testing.expect(t, pin_fetchable({source = "/srv/x.git", commit = commit}))
	testing.expect(t, !pin_fetchable({source = "--upload-pack=x", commit = commit}))
	testing.expect(t, !pin_fetchable({source = "ext::sh -c x", commit = commit}))
	testing.expect(t, !pin_fetchable({source = "/srv/x.git", commit = "v1.0.0"}))
	testing.expect(t, !pin_fetchable({source = "/srv/x.git", commit = strings.repeat("A", 40, context.temp_allocator)}))
}

@(test)
the_collection_directory_follows_the_lock :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	one, two := pins_key(transmute([]u8)string("a")), pins_key(transmute([]u8)string("b"))
	testing.expect_value(t, len(one), 64)
	testing.expect(t, one != two)
	testing.expect_value(t, one, pins_key(transmute([]u8)string("a")))
}

// A repository with one commit, the lock that pins it, and the cache directory.
dep_test_pinned :: proc(t: ^testing.T, hash_override := "") -> (root: string, cache: string) {
	root = dep_test_tree(t, {
		{"upstream/src/a.odin", "package x\n"},
		{"upstream/LICENSE", "terms"},
		{"upstream/notes.md", "n"},
	})
	upstream := fmt.aprintf("%s/upstream", root)
	identity := []string{"git", "-C", upstream, "-c", "user.name=t", "-c", "user.email=t@example.invalid"}
	for arguments in ([][]string{{"init", "-q"}, {"add", "."}, {"commit", "-q", "-m", "one"}}) {
		command := make([dynamic]string)
		append(&command, ..identity)
		append(&command, ..arguments)
		_, code := output(command[:])
		testing.expect_value(t, code, 0)
	}
	commit, code := output({"git", "-C", upstream, "rev-parse", "HEAD"})
	testing.expect_value(t, code, 0)
	digest := hash_override if hash_override != "" else dep_test_digest({{"LICENSE", "terms"}, {"a.odin", "package x\n"}})
	lock := fmt.aprintf(
		`{{"format":1,"packages":[{{"name":"x","source":"%s","tag":"v1","commit":"%s","hash":"%s"}}]}}`,
		upstream,
		strings.trim_space(commit),
		digest,
	)
	testing.expect(t, directory_ensure(fmt.aprintf("%s/project/.krs", root)))
	testing.expect(t, os.write_entire_file(fmt.aprintf("%s/project/.krs/packages.json", root), lock) == nil)
	return root, fmt.aprintf("%s/cache", root)
}

@(test)
the_pinned_collection_is_fetched_once_and_then_reused :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root, cache := dep_test_pinned(t)
	defer os.remove_all(root)
	project := fmt.aprintf("%s/project", root)
	path, ok := pinned_collection(project, cache)
	if !testing.expect(t, ok) {
		return
	}
	testing.expect(t, os.is_file(fmt.aprintf("%s/x/a.odin", path)))
	testing.expect(t, !os.exists(fmt.aprintf("%s/x/notes.md", path)))
	testing.expect_value(
		t,
		len(deps_compare({
			{
				name = "x",
				hash = dep_test_digest({
					{"LICENSE", "terms"},
					{"a.odin", "package x\n"},
				}),
			},
		}, path)),
		0,
	)
	// Without the upstream, only the cache can answer.
	testing.expect(t, os.remove_all(fmt.aprintf("%s/upstream", root)) == nil)
	again, reused := pinned_collection(project, cache)
	testing.expect(t, reused)
	testing.expect_value(t, again, path)
}

@(test)
a_fetch_with_the_wrong_hash_leaves_nothing_in_the_cache :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	root, cache := dep_test_pinned(t, strings.repeat("0", 64))
	defer os.remove_all(root)
	_, ok := pinned_collection(fmt.aprintf("%s/project", root), cache)
	testing.expect(t, !ok)
	entries, _ := os.read_all_directory_by_path(cache, context.allocator)
	testing.expect_value(t, len(entries), 0)
}
