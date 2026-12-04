import { test } from 'node:test';
import assert from 'node:assert/strict';

import { RULES, scanFiles, reportToMarkdown, canonicalReport } from '../src/scanner.js';

function scan(content, name = 'realm.gno') {
  return scanFiles([{ name, content }]);
}

function findingsFor(report, ruleId) {
  return report.findings.filter((finding) => finding.ruleId === ruleId);
}

function assertDetected(report, ruleId, line) {
  const found = findingsFor(report, ruleId);
  assert.equal(found.length, 1, `expected exactly one ${ruleId} finding, got ${JSON.stringify(report.findings)}`);
  assert.equal(found[0].line, line, `${ruleId} should be reported on line ${line}`);
  assert.ok(found[0].title.length > 0);
  assert.ok(found[0].detail.length > 0);
  assert.ok(found[0].fix.length > 0);
  assert.ok(found[0].evidence.length > 0);
}

function assertNotDetected(report, ruleId) {
  assert.deepEqual(
    findingsFor(report, ruleId),
    [],
    `expected no ${ruleId} finding, got ${JSON.stringify(report.findings)}`,
  );
}

test('RULES metadata: 9 unique rules with valid severities', () => {
  assert.equal(RULES.length, 9);
  assert.equal(new Set(RULES.map((rule) => rule.id)).size, 9);
  for (const rule of RULES) {
    assert.ok(['critical', 'high', 'medium', 'low', 'info'].includes(rule.severity), rule.id);
    assert.ok(typeof rule.title === 'string' && rule.title.length > 0, rule.id);
    assert.ok(typeof rule.description === 'string' && rule.description.length > 0, rule.id);
  }
});

// --- Rule 1: origin-send-without-user-call ---------------------------------

test('origin-send-without-user-call: vulnerable fixture detected on line 6', () => {
  const report = scan(`package demo

import "chain/runtime/unsafe"

func Deposit(cur realm) {
	send := unsafe.OriginSend()
	_ = send
}
`);
  assertDetected(report, 'origin-send-without-user-call', 6);
  assert.equal(findingsFor(report, 'origin-send-without-user-call')[0].severity, 'critical');
});

test('origin-send-without-user-call: safe fixture with IsUserCall guard', () => {
  const report = scan(`package demo

import "chain/runtime/unsafe"

func Deposit(cur realm) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	send := unsafe.OriginSend()
	_ = send
}
`);
  assertNotDetected(report, 'origin-send-without-user-call');
});

test('payable IsUser-only function is reported once, not double-counted', () => {
  const report = scan(`package demo

import "chain/runtime/unsafe"

func Deposit(cur realm) {
	if !cur.Previous().IsUser() {
		panic("not a user")
	}
	send := unsafe.OriginSend()
	_ = send
}
`);
  assertDetected(report, 'origin-send-without-user-call', 9);
  assertNotDetected(report, 'is-user-only-auth');
});

test('origin-send-without-user-call: IsUserCall in a local guard helper counts', () => {
  const report = scan(`package demo

import "chain/runtime/unsafe"

func assertUserCall(cur realm) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
}

func Deposit(cur realm) {
	assertUserCall(cur)
	send := unsafe.OriginSend()
	_ = send
}
`);
  assertNotDetected(report, 'origin-send-without-user-call');
});

// --- Rule 2: is-user-only-auth ---------------------------------------------

test('is-user-only-auth: vulnerable fixture detected on line 6', () => {
  const report = scan(`package demo

var owner address

func Withdraw(cur realm, amount int64) {
	if !cur.Previous().IsUser() {
		panic("not a user")
	}
	_ = amount
}
`);
  assertDetected(report, 'is-user-only-auth', 6);
});

test('is-user-only-auth: safe fixtures (IsUserCall guard, read-only IsUser)', () => {
  const report = scan(`package demo

func Withdraw(cur realm, amount int64) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	if !cur.Previous().IsUser() {
		panic("not a user")
	}
	_ = amount
}

func GetStatus(cur realm) bool {
	return cur.Previous().IsUser()
}
`);
  assertNotDetected(report, 'is-user-only-auth');
});

// --- Rule 3: banker-stored-in-state ----------------------------------------

test('banker-stored-in-state: global var detected on line 5', () => {
  const report = scan(`package demo

import "chain/banker"

var savedBanker banker.Banker
`);
  assertDetected(report, 'banker-stored-in-state', 5);
});

test('banker-stored-in-state: struct field detected on line 7', () => {
  const report = scan(`package demo

import "chain/banker"

type Vault struct {
	owner address
	bk    banker.Banker
}
`);
  assertDetected(report, 'banker-stored-in-state', 7);
});

test('banker-stored-in-state: inferred global initializer detected on line 3', () => {
  const report = scan(`package demo
import "chain/banker"
var saved = banker.NewReadonlyBanker()
`);
  assertDetected(report, 'banker-stored-in-state', 3);
});

test('banker-stored-in-state: safe fixture with local banker', () => {
  const report = scan(`package demo

import "chain/banker"

func Balance(cur realm) int64 {
	b := banker.NewReadonlyBanker()
	_ = b
	return 0
}
`);
  assertNotDetected(report, 'banker-stored-in-state');
});

// --- Rule 4: get-coins-caller-address --------------------------------------

test('get-coins-caller-address: vulnerable fixture detected on line 6', () => {
  const report = scan(`package demo

import "chain/banker"

func BalanceOf(cur realm, addr address) int64 {
	coins := banker.NewReadonlyBanker().GetCoins(addr)
	return coins.AmountOf("ugnot")
}
`);
  assertDetected(report, 'get-coins-caller-address', 6);
});

test('get-coins-caller-address: safe fixtures (GetCoin, realm address)', () => {
  const report = scan(`package demo

import "chain/banker"

var realmAddr address

func Balance(cur realm) int64 {
	return banker.NewReadonlyBanker().GetCoin(realmAddr, "ugnot")
}

func AllCoins(cur realm) int64 {
	coins := banker.NewReadonlyBanker().GetCoins(realmAddr)
	return coins.AmountOf("ugnot")
}
`);
  assertNotDetected(report, 'get-coins-caller-address');
});

// --- Rule 5: render-unsanitized-input --------------------------------------

test('render-unsanitized-input: vulnerable fixture detected on line 6', () => {
  const report = scan(`package demo

var title string

func Render(path string) string {
	return "# " + title + " / " + path
}
`);
  assertDetected(report, 'render-unsanitized-input', 6);
});

test('render-unsanitized-input: safe fixture with sanitize.Escape', () => {
  const report = scan(`package demo

import "gno.land/p/nt/markdown/sanitize/v0"

var title string

func Render(path string) string {
	return "# " + sanitize.Escape(title) + " / " + sanitize.Escape(path)
}
`);
  assertNotDetected(report, 'render-unsanitized-input');
});

test('render-unsanitized-input: safe fixture with static output and path switch', () => {
  const report = scan(`package demo

func Render(path string) string {
	if path == "about" {
		return "# About"
	}
	return "# Home"
}
`);
  assertNotDetected(report, 'render-unsanitized-input');
});

// --- Rule 6: unbounded-iteration -------------------------------------------

test('unbounded-iteration: vulnerable range in Render detected on line 7', () => {
  const report = scan(`package demo

var scores []int

func Render(path string) string {
	total := 0
	for _, s := range scores {
		total += s
	}
	_ = total
	return "scores"
}
`);
  assertDetected(report, 'unbounded-iteration', 7);
});

test('unbounded-iteration: vulnerable AVL Iterate in Render detected on line 8', () => {
  const report = scan(`package demo

import "gno.land/p/nt/avl/v0"

var tree *avl.Tree

func Render(path string) string {
	tree.Iterate("", "", func(key string, value interface{}) bool {
		return false
	})
	return "tree"
}
`);
  assertDetected(report, 'unbounded-iteration', 8);
});

test('unbounded-iteration: safe fixture with limit and break guard', () => {
  const report = scan(`package demo

var scores []int

func List(cur realm, limit int) int {
	total := 0
	count := 0
	for _, s := range scores {
		if count >= limit {
			break
		}
		total += s
		count++
	}
	return total
}
`);
  assertNotDetected(report, 'unbounded-iteration');
});

// --- Rule 7: auth-by-address-parameter -------------------------------------

test('auth-by-address-parameter: vulnerable fixture detected on line 6', () => {
  const report = scan(`package demo

var owner address

func SetFee(cur realm, caller address, fee int64) {
	if caller != owner {
		panic("not owner")
	}
	_ = fee
}
`);
  assertDetected(report, 'auth-by-address-parameter', 6);
  assert.equal(findingsFor(report, 'auth-by-address-parameter')[0].severity, 'critical');
});

test('auth-by-address-parameter: safe fixture with Previous().Address()', () => {
  const report = scan(`package demo

var owner address
var fee int64

func SetFee(cur realm, recipient address, amount int64) {
	if cur.Previous().Address() != owner {
		panic("not owner")
	}
	if recipient == address("") {
		panic("empty recipient")
	}
	fee = amount
	_ = recipient
}
`);
  assertNotDetected(report, 'auth-by-address-parameter');
});

// --- Rule 8: origin-caller-auth --------------------------------------------

test('origin-caller-auth: vulnerable fixture detected on line 8', () => {
  const report = scan(`package demo

import "chain/runtime/unsafe"

var owner address

func Admin(cur realm) {
	if unsafe.OriginCaller() != owner {
		panic("not owner")
	}
}
`);
  assertDetected(report, 'origin-caller-auth', 8);
});

test('origin-caller-auth: safe fixture with display-only OriginCaller', () => {
  const report = scan(`package demo

import "chain/runtime/unsafe"

func WhoAmI(cur realm) address {
	return unsafe.OriginCaller()
}
`);
  assertNotDetected(report, 'origin-caller-auth');
});

// --- Rule 9: math-rand-for-value -------------------------------------------

test('math-rand-for-value: vulnerable fixture detected on line 8', () => {
  const report = scan(`package demo

import "math/rand"

var players []address

func PickWinner(cur realm) address {
	i := rand.Intn(len(players))
	return players[i]
}
`);
  assertDetected(report, 'math-rand-for-value', 8);
});

test('math-rand-for-value: safe fixture with cosmetic rand use', () => {
  const report = scan(`package demo

import "math/rand"

var quotes []string

func quoteOfTheMoment() string {
	i := rand.Intn(len(quotes))
	return quotes[i]
}
`);
  assertNotDetected(report, 'math-rand-for-value');
});

// --- Parsing robustness -----------------------------------------------------

test('trigger words inside comments and strings produce no findings', () => {
  const report = scan(`package demo

// Deposit reads unsafe.OriginSend() with IsUser() only,
// OriginCaller() == owner, rand.Intn picks the winner.
/* var saved banker.Banker
   func PickWinner(cur realm) { _ = rand.Intn(3) } */

func Info(cur realm) string {
	s := "OriginSend() IsUser() GetCoins(addr) OriginCaller() == owner"
	return s
}
`);
  assert.deepEqual(report.findings, []);
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A');
});

test('globals resolve across files of the same package', () => {
  const report = scanFiles([
    { name: 'state.gno', content: 'package demo\n\nvar owner address\n' },
    {
      name: 'admin.gno',
      content: `package demo

func SetFee(cur realm, caller address) {
	if caller != owner {
		panic("not owner")
	}
}
`,
    },
  ]);
  const found = findingsFor(report, 'auth-by-address-parameter');
  assert.equal(found.length, 1);
  assert.equal(found[0].file, 'admin.gno');
  assert.equal(found[0].line, 4);
});

// --- Scoring / grade --------------------------------------------------------

function criticalFile(n) {
  const fns = Array.from(
    { length: n },
    (_, i) => `func Pay${i}(cur realm) { _ = unsafe.OriginSend() }`,
  ).join('\n');
  return { name: 'critical.gno', content: `package demo\nimport "chain/runtime/unsafe"\n${fns}\n` };
}

function highFile(n) {
  const fns = Array.from(
    { length: n },
    (_, i) =>
      `func Admin${i}(cur realm) { if unsafe.OriginCaller() != owner { panic("x") } }`,
  ).join('\n');
  return {
    name: 'high.gno',
    content: `package demo\nimport "chain/runtime/unsafe"\nvar owner address\n${fns}\n`,
  };
}

function mediumFile(n) {
  const fns = Array.from(
    { length: n },
    (_, i) =>
      `func BalanceOf${i}(cur realm, addr address) int64 { return banker.NewReadonlyBanker().GetCoins(addr).AmountOf("ugnot") }`,
  ).join('\n');
  return { name: 'medium.gno', content: `package demo\nimport "chain/banker"\n${fns}\n` };
}

test('score and grade follow the documented weights and thresholds', () => {
  // 100 - 8 = 92 -> A; 100 - 16 = 84 -> B (straddles the A/B boundary).
  let report = scanFiles([mediumFile(1)]);
  assert.equal(report.findings.length, 1);
  assert.equal(report.score, 92);
  assert.equal(report.grade, 'A');

  report = scanFiles([mediumFile(2)]);
  assert.equal(report.findings.length, 2);
  assert.equal(report.score, 84);
  assert.equal(report.grade, 'B');

  // 100 - 25 = 75 -> B (exact boundary).
  report = scanFiles([criticalFile(1)]);
  assert.equal(report.findings.length, 1);
  assert.equal(report.score, 75);
  assert.equal(report.grade, 'B');

  // 100 - 25 - 15 = 60 -> C (exact boundary).
  report = scanFiles([criticalFile(1), highFile(1)]);
  assert.equal(report.findings.length, 2);
  assert.equal(report.score, 60);
  assert.equal(report.grade, 'C');

  // 100 - 50 - 8 = 42 -> D.
  report = scanFiles([criticalFile(2), mediumFile(1)]);
  assert.equal(report.findings.length, 3);
  assert.equal(report.score, 42);
  assert.equal(report.grade, 'D');

  // 100 - 125 floors at 0 -> F.
  report = scanFiles([criticalFile(5)]);
  assert.equal(report.findings.length, 5);
  assert.equal(report.score, 0);
  assert.equal(report.grade, 'F');
});

test('stats and rulesChecked describe the scan', () => {
  const report = scan(`package demo

import "chain/runtime/unsafe"

func Deposit(cur realm) {
	send := unsafe.OriginSend()
	_ = send
}
`);
  assert.deepEqual(report.rulesChecked, RULES.map((rule) => rule.id));
  assert.equal(report.stats.rulesChecked, 9);
  assert.equal(report.stats.fileCount, 1);
  assert.equal(report.stats.functionCount, 1);
  assert.equal(report.stats.findingCount, 1);
  assert.equal(report.stats.bySeverity.critical, 1);
  assert.equal(report.stats.byRule['origin-send-without-user-call'], 1);
});

// --- Exports ----------------------------------------------------------------

test('reportToMarkdown includes score, grade, rule, location, and fix', () => {
  const report = scan(
    `package demo

import "chain/runtime/unsafe"

func Deposit(cur realm) {
	send := unsafe.OriginSend()
	_ = send
}
`,
    'vault.gno',
  );
  const markdown = reportToMarkdown(report, { realmPath: 'gno.land/r/demo/vault' });
  assert.ok(markdown.includes('# Lantern report — gno.land/r/demo/vault'));
  assert.ok(markdown.includes('**75/100 (B)**'));
  assert.ok(markdown.includes('origin-send-without-user-call'));
  assert.ok(markdown.includes('`vault.gno:6`'));
  assert.ok(markdown.includes('Fix:'));
  assert.ok(markdown.includes('IsUserCall'));
});

test('reportToMarkdown handles a clean report', () => {
  const markdown = reportToMarkdown(scanFiles([]));
  assert.ok(markdown.includes('**100/100 (A)**'));
  assert.ok(markdown.includes('No findings'));
});

test('canonicalReport is deterministic, order-independent, and timestamp-free', () => {
  const state = { name: 'state.gno', content: 'package demo\n\nvar owner address\n' };
  const admin = {
    name: 'admin.gno',
    content: `package demo

func SetFee(cur realm, caller address) {
	if caller != owner {
		panic("not owner")
	}
}
`,
  };
  const forward = canonicalReport(scanFiles([state, admin]));
  const reversed = canonicalReport(scanFiles([admin, state]));
  assert.equal(forward, reversed);
  assert.equal(forward, canonicalReport(scanFiles([state, admin])));
  const parsed = JSON.parse(forward);
  assert.equal(parsed.v, 1);
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.findings[0].ruleId, 'auth-by-address-parameter');
  assert.ok(!forward.includes('generatedAt'));
  assert.ok(!forward.includes('timestamp'));
  assert.notEqual(forward, canonicalReport(scanFiles([])));
});

// --- Edge cases -------------------------------------------------------------

test('empty file and file without functions scan clean', () => {
  const report = scanFiles([
    { name: 'empty.gno', content: '' },
    { name: 'globals.gno', content: 'package demo\n\nvar count int\n' },
  ]);
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A');
  assert.deepEqual(report.findings, []);
  assert.equal(report.stats.fileCount, 2);
  assert.equal(report.stats.functionCount, 0);
  assert.equal(report.stats.totalLines, 3);
});

test('options.rules runs only the requested subset and ignores unknown ids', () => {
  const content = `package demo

import "chain/runtime/unsafe"

func Deposit(cur realm) {
	send := unsafe.OriginSend()
	_ = send
}
`;
  const subset = scanFiles([{ name: 'realm.gno', content }], { rules: ['math-rand-for-value'] });
  assert.deepEqual(subset.rulesChecked, ['math-rand-for-value']);
  assert.deepEqual(subset.findings, []);
  assert.equal(subset.score, 100);

  const withUnknown = scanFiles([{ name: 'realm.gno', content }], {
    rules: ['no-such-rule', 'origin-send-without-user-call'],
  });
  assert.deepEqual(withUnknown.rulesChecked, ['origin-send-without-user-call']);
  assert.equal(withUnknown.findings.length, 1);
});

test('invalid input throws TypeError', () => {
  assert.throws(() => scanFiles('not-an-array'), TypeError);
  assert.throws(() => scanFiles([{ name: 'a.gno' }]), TypeError);
  assert.throws(() => scanFiles([{ name: 'a.gno', content: 42 }]), TypeError);
  assert.throws(() => scanFiles([], { rules: 'origin-send-without-user-call' }), TypeError);
});

test('regression: AssertOriginCall guard satisfies OriginSend pairing (wugnot pattern)', () => {
  const content = `package wugnot

import (
	"chain/runtime"
	"chain/runtime/unsafe"
)

func Deposit(cur realm) {
	runtime.AssertOriginCall()
	sent := unsafe.OriginSend()
	_ = sent
}
`;
  assertNotDetected(scan(content), 'origin-send-without-user-call');
});

test('regression: numeric BalanceOf result in Render is not string injection (wugnot pattern)', () => {
  const content = `package wugnot

import "gno.land/p/nt/ufmt/v0"

func Render(path string) string {
	owner := address(path)
	balance := Token.BalanceOf(owner)
	return ufmt.Sprintf("%d", balance)
}
`;
  assertNotDetected(scan(content), 'render-unsanitized-input');
});
