// Sends SES messages with ses_send and the default executor to an owned TLS
// server that speaks HTTP/2 only, as SES endpoints negotiate it.
//
// Usage: run from the repository root. The server offers ALPN h2 alone, so a
// client that cannot speak HTTP/2 fails the handshake. Each case answers one
// send and checks what both sides observed; the probe's executor sends the
// request to the server's loopback port and trusts the fixture certificate.
package main

import aws "shared:aws"
import async "shared:async"
import credentials "shared:async/tls/credentials"
import store "shared:async/tls/credentials/store"
import "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:time"

CERTIFICATE :: "tests/e2e/native_errors/tls/localhost.pem"
PRIVATE_KEY :: "tests/e2e/native_errors/tls/rsa2048.pem"
SES_PATH :: "/v2/email/outbound-emails"
SENDER :: "sender@example.com"
RECIPIENT :: "recipient@example.com"
SUBJECT :: "public fixture subject"
TEXT :: "public fixture text"
MESSAGE_ID :: "public-fixture-message"
// Under aws.HTTP_RESPONSE_LIMIT, over several 16 KiB DATA frames.
PADDED_BYTES :: 60000
// Past the response limit and past the client's 64 KiB stream window, so the
// client must grow the window or drop the stream to finish.
OVERSIZE_BYTES :: 256 * 1024

Answer :: enum {
	Accepted,
	Accepted_Padded,
	Oversize,
	Rejected,
}

Case :: struct {
	name:     string,
	answer:   Answer,
	expected: aws.SES_Error,
}

CASES :: [?]Case {
	{"accepted", .Accepted, .None},
	{"accepted-padded", .Accepted_Padded, .None},
	{"oversize", .Oversize, .Invalid_Response},
	{"rejected", .Rejected, .Rejected},
}

// What the handler saw of the current case. One send runs at a time, and the
// handler writes this before it answers, so the probe reads it after ses_send.
Seen :: struct {
	requests:      int,
	http2, signed: bool,
	message:       bool,
	failure:       string,
	used:          int,
	body:          [4096]u8,
}

seen: Seen
current: Answer
port: int
answers: [Answer]string

Site :: struct {
	task:   async.Task,
	server: async.Server,
	store:  ^store.Store,
	begun:  bool,
	ready:  sync.Sema,
	done:   sync.Sema,
	error:  async.Error,
}

fail :: proc(format: string, args: ..any) -> ! {
	fmt.eprintf("ses-http2: ")
	fmt.eprintf(format, ..args)
	fmt.eprintln()
	os.exit(1)
}

handle :: proc(r: ^async.Server_Request, w: ^async.Server_Response, user: rawptr) -> async.Resume_Result {
	for {
		if seen.used == len(seen.body) {
			seen.failure = "request body exceeds the fixture bound"
			break
		}
		count, error := async.request_body_read(r, seen.body[seen.used:])
		seen.used += count
		if error.kind == .Pending {
			return .Waiting
		}
		if error.kind == .Peer_Closed {
			break
		}
		if error.kind != .None {
			seen.failure = "request body not read"
			return .Done
		}
	}
	seen.requests += 1
	request_check(r)
	status := 400 if current == .Rejected else 200
	headers := []async.Http_Header{{name = "content-type", value = "application/json"}}
	if async.response_text(w, status, answers[current], headers).kind != .None {
		seen.failure = "answer not sent"
	}
	return .Done
}

// Records whether the request is the signed SES send the probe made, over HTTP/2.
request_check :: proc(r: ^async.Server_Request) {
	seen.http2 = async.request_protocol(r) == .H2
	content_type, _ := async.request_header(r, "content-type")
	authorization, has_authorization := async.request_header(r, "authorization")
	_, has_date := async.request_header(r, "x-amz-date")
	token, _ := async.request_header(r, "x-amz-security-token")
	seen.signed =
		async.request_method(r) == "POST" &&
		async.request_path(r) == SES_PATH &&
		content_type == "application/json" &&
		has_authorization &&
		strings.has_prefix(authorization, "AWS4-HMAC-SHA256 Credential=public-fixture-key/") &&
		strings.contains(authorization, "/us-east-1/ses/aws4_request") &&
		has_date &&
		token == "public-fixture-session"
	message: struct {
		FromEmailAddress: string,
		Destination:      struct {
			ToAddresses: []string,
		},
		Content:          struct {
			Simple: struct {
				Subject: struct {
					Data: string,
				},
				Body:    struct {
					Text: struct {
						Data: string,
					},
				},
			},
		},
	}
	if json.unmarshal(seen.body[:seen.used], &message, allocator = context.temp_allocator) != nil {
		return
	}
	seen.message =
		message.FromEmailAddress == SENDER &&
		len(message.Destination.ToAddresses) == 1 &&
		message.Destination.ToAddresses[0] == RECIPIENT &&
		message.Content.Simple.Subject.Data == SUBJECT &&
		message.Content.Simple.Body.Text.Data == TEXT
}

// The default executor, sent to the owned server and trusting its certificate.
loopback_execute :: proc(request: aws.HTTP_Request) -> ([]u8, aws.HTTP_Result) {
	redirected := request
	path := request.url[strings.index(request.url, SES_PATH):]
	redirected.url = fmt.tprintf("https://127.0.0.1:%d%s", port, path)
	redirected.ca_file = CERTIFICATE
	return aws.http_execute_default(redirected)
}

site_resume :: proc(data: rawptr) -> async.Resume_Result {
	site := cast(^Site)data
	if !site.begun {
		site.begun = true
		config := async.Server_Config {
			endpoint  = {net.IP4_Loopback, 0},
			tls       = async.Accept_TLS_Config{store = site.store},
			protocols = {.H2},
		}
		site.error = async.server_begin(&site.server, &site.task, config, handle, site)
		sync.post(&site.ready)
		if site.error.kind != .None {
			return .Done
		}
	}
	return async.server_resume(&site.server)
}

site_cancel :: proc(data: rawptr) -> async.Resume_Result {
	return async.server_cancel(&(cast(^Site)data).server)
}

site_done :: proc(data: rawptr) {
	site := cast(^Site)data
	async.server_destroy(&site.server)
	sync.post(&site.done)
}

credential_store_load :: proc() -> ^store.Store {
	chain, chain_error := os.read_entire_file(CERTIFICATE, context.allocator)
	key, key_error := os.read_entire_file(PRIVATE_KEY, context.allocator)
	if chain_error != nil || key_error != nil {
		fail("TLS fixtures not readable; run from the repository root")
	}
	defer delete(chain)
	defer delete(key)
	credential, credential_error := credentials.create(chain, key, {}, context.allocator)
	if credential_error != .None {
		fail("TLS fixture credential rejected: %v", credential_error)
	}
	credential_store, store_error := store.create({}, context.allocator)
	if store_error.kind != .None || store.replace(credential_store, &credential).kind != .None {
		fail("TLS fixture credential not stored")
	}
	return credential_store
}

answers_make :: proc() {
	answers[.Accepted] = fmt.aprintf(`{{"MessageId":"%s"}}`, MESSAGE_ID)
	padding := strings.repeat(" ", PADDED_BYTES)
	answers[.Accepted_Padded] = fmt.aprintf(`{{"MessageId":"%s"%s}}`, MESSAGE_ID, padding)
	delete(padding)
	answers[.Oversize] = strings.repeat("x", OVERSIZE_BYTES)
	answers[.Rejected] = `{"message":"public fixture rejection"}`
}

answers_free :: proc() {
	delete(answers[.Accepted])
	delete(answers[.Accepted_Padded])
	delete(answers[.Oversize])
}

// Sends every case and prints one observation per case. True when all passed.
cases_run :: proc() -> bool {
	config := aws.SES_Config {
		region    = "us-east-1",
		sender    = SENDER,
		recipient = RECIPIENT,
	}
	fixture := aws.AWS_Credentials {
		access_key    = "public-fixture-key",
		secret_key    = "public-fixture-secret",
		session_token = "public-fixture-session",
	}
	all := true
	for item, index in CASES {
		fmt.printf("progress: case %d/%d %s\n", index + 1, len(CASES), item.name)
		seen = {}
		current = item.answer
		started := time.tick_now()
		error := aws.ses_send(config, fixture, SUBJECT, TEXT, time.now(), loopback_execute)
		elapsed := time.tick_since(started)
		passed :=
			error == item.expected &&
			seen.requests == 1 &&
			seen.http2 &&
			seen.signed &&
			seen.message &&
			seen.failure == "" &&
			elapsed < aws.SES_TIMEOUT_MS * time.Millisecond
		all &&= passed
		fmt.printf(
			`{{"case":"%s","passed":%v,"error":"%v","http2":%v,"signed":%v,"message":%v,"failure":"%s"}}`,
			item.name,
			passed,
			error,
			seen.http2,
			seen.signed,
			seen.message,
			seen.failure,
		)
		fmt.println()
	}
	return all
}

main :: proc() {
	runtime: async.Runtime
	if error := async.init(&runtime, {workers = 2, task_capacity = 64, io_capacity = 64}); error.kind != .None {
		fail("runtime not available: %v", error)
	}
	if async.start(&runtime).kind != .None {
		fail("runtime not started")
	}
	answers_make()
	defer answers_free()
	site := new(Site)
	defer free(site)
	site.store = credential_store_load()
	defer store.destroy(&site.store)
	site.task = {
		data      = site,
		resume    = site_resume,
		on_cancel = site_cancel,
		on_done   = site_done,
	}
	async.spawn(&runtime, &site.task)
	sync.wait(&site.ready)
	if site.error.kind != .None {
		fail("owned HTTP/2 server not started: %v", site.error)
	}
	port = async.server_port(&site.server)
	passed := cases_run()
	async.server_shutdown(&site.server, async.deadline_after(&runtime, 2 * time.Second))
	sync.wait(&site.done)
	async.shutdown(&runtime)
	async.join(&runtime)
	if async.destroy(&runtime).kind != .None {
		fail("runtime not released")
	}
	fmt.printf(`{{"passed":%v,"cases":%d}}`, passed, len(CASES))
	fmt.println()
	if !passed {
		os.exit(1)
	}
}
