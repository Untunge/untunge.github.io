package lantern_registry

import (
	"strconv"
	"strings"
	"testing"

	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/testutils/v0"
)

// Deterministic, checksum-valid test addresses.
var (
	alice = testutils.TestAddress("alice")
	bob   = testutils.TestAddress("bob")
)

var (
	hashA = strings.Repeat("a", 64)
	hashB = strings.Repeat("0123456789abcdef", 4) // 64 hex characters
)

// resetState gives every test a clean registry: tests in one package
// share package-level state, exactly like on-chain state is shared.
func resetState() {
	reports = avl.Tree{}
}

// mustPanic asserts that f aborts. RegisterReport is a crossing
// function, so its panics cross a realm boundary and cannot be caught
// by defer/recover; revive is the test-mode builtin for asserting on
// them. Validation panics happen before any state is touched, so a
// rejected call leaves the registry unchanged.
func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	if r := revive(f); r == nil {
		t.Fatalf("expected panic: %s", what)
	}
}

func TestRegisterAndGet(cur realm, t *testing.T) {
	resetState()
	testing.SetHeight(123)
	testing.SetRealm(testing.NewUserRealm(alice))
	RegisterReport(cross(cur), "gno.land/r/demo/counter", hashA, 92)

	if Count() != 1 {
		t.Fatalf("Count() = %d, want 1", Count())
	}
	reportHash, score, inspections, recorder, height, found := GetReport("gno.land/r/demo/counter")
	if !found {
		t.Fatal("GetReport did not find the registered path")
	}
	if reportHash != hashA {
		t.Errorf("reportHash = %q, want %q", reportHash, hashA)
	}
	if score != 92 {
		t.Errorf("score = %d, want 92", score)
	}
	if inspections != 1 {
		t.Errorf("inspections = %d, want 1", inspections)
	}
	if recorder != alice {
		t.Errorf("recorder = %s, want %s", recorder.String(), alice.String())
	}
	if height != 123 {
		t.Errorf("height = %d, want 123", height)
	}

	if _, _, _, _, _, found := GetReport("gno.land/r/demo/unknown"); found {
		t.Error("GetReport found a path that was never registered")
	}
}

func TestRegisterAgainUpdatesLatestReport(cur realm, t *testing.T) {
	resetState()
	testing.SetRealm(testing.NewUserRealm(alice))
	RegisterReport(cross(cur), "gno.land/r/demo/counter", hashA, 40)

	testing.SetRealm(testing.NewUserRealm(bob))
	RegisterReport(cross(cur), "gno.land/r/demo/counter", hashB, 95)

	if Count() != 1 {
		t.Fatalf("Count() = %d, want 1 (same path registered twice)", Count())
	}
	reportHash, score, inspections, recorder, _, found := GetReport("gno.land/r/demo/counter")
	if !found {
		t.Fatal("GetReport did not find the registered path")
	}
	if inspections != 2 {
		t.Errorf("inspections = %d, want 2", inspections)
	}
	if score != 95 {
		t.Errorf("score = %d, want latest score 95", score)
	}
	if reportHash != hashB {
		t.Errorf("reportHash = %q, want latest hash %q", reportHash, hashB)
	}
	if recorder != bob {
		t.Errorf("recorder = %s, want latest recorder %s", recorder.String(), bob.String())
	}
}

func TestRegisterRejectsInvalidInput(cur realm, t *testing.T) {
	resetState()

	testing.SetRealm(testing.NewUserRealm(alice))
	mustPanic(t, "empty path", func() {
		RegisterReport(cross(cur), "", hashA, 50)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	mustPanic(t, "path without gno.land/ prefix", func() {
		RegisterReport(cross(cur), "r/demo/counter", hashA, 50)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	mustPanic(t, "path naming nothing below gno.land/", func() {
		RegisterReport(cross(cur), "gno.land/", hashA, 50)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	mustPanic(t, "short report hash", func() {
		RegisterReport(cross(cur), "gno.land/r/demo/counter", "abcd", 50)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	mustPanic(t, "non-hex report hash", func() {
		RegisterReport(cross(cur), "gno.land/r/demo/counter", strings.Repeat("g", 64), 50)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	mustPanic(t, "negative score", func() {
		RegisterReport(cross(cur), "gno.land/r/demo/counter", hashA, -1)
	})
	testing.SetRealm(testing.NewUserRealm(alice))
	mustPanic(t, "score above 100", func() {
		RegisterReport(cross(cur), "gno.land/r/demo/counter", hashA, 101)
	})

	if Count() != 0 {
		t.Fatalf("Count() = %d, want 0 after rejected registrations", Count())
	}
}

func TestRenderListsPathScoreAndGrade(cur realm, t *testing.T) {
	resetState()
	testing.SetRealm(testing.NewUserRealm(alice))
	RegisterReport(cross(cur), "gno.land/r/demo/counter", hashA, 92)

	out := Render("")
	// sanitize.TableCell escapes "." (and "-" and "_"), so the raw
	// markdown carries gno\.land; it displays as gno.land. Machine
	// consumers should use GetReport, not parse Render.
	if !strings.Contains(out, "gno\\.land/r/demo/counter") {
		t.Errorf("Render does not contain the inspected path:\n%s", out)
	}
	if !strings.Contains(out, "| 92 | A |") {
		t.Errorf("Render does not contain score 92 with grade A:\n%s", out)
	}
	if !strings.Contains(out, hashA) {
		t.Errorf("Render does not contain the report hash:\n%s", out)
	}
}

func TestRenderSanitizesEvilPath(cur realm, t *testing.T) {
	resetState()
	evil := "gno.land/r/evil/[click](javascript:alert(1))|x\n# Evil"
	testing.SetRealm(testing.NewUserRealm(alice))
	RegisterReport(cross(cur), evil, hashA, 10)

	out := Render("")
	// The raw markdown must not survive: no live link, no table-cell
	// breakout, and no injected heading.
	if strings.Contains(out, "[click](") {
		t.Errorf("Render contains a raw markdown link from the path:\n%s", out)
	}
	if strings.Contains(out, "](javascript:") {
		t.Errorf("Render contains a raw javascript: link from the path:\n%s", out)
	}
	if strings.Contains(out, "\n# Evil") {
		t.Errorf("Render contains an injected heading from the path:\n%s", out)
	}
	// The entry is still listed, with its score.
	if !strings.Contains(out, "click") {
		t.Errorf("Render does not list the evil path at all:\n%s", out)
	}
	if !strings.Contains(out, "| 10 | F |") {
		t.Errorf("Render does not contain score 10 with grade F:\n%s", out)
	}
}

func TestRenderIsBounded(cur realm, t *testing.T) {
	resetState()
	for i := 0; i < 60; i++ {
		testing.SetRealm(testing.NewUserRealm(alice))
		RegisterReport(cross(cur), "gno.land/r/demo/realm"+strconv.Itoa(i), hashA, 50)
	}
	if Count() != 60 {
		t.Fatalf("Count() = %d, want 60", Count())
	}

	out := Render("")
	if rows := strings.Count(out, "| gno\\.land/r/demo/realm"); rows != 50 {
		t.Errorf("Render shows %d entries, want the bound of 50:\n%s", rows, out)
	}
	if !strings.Contains(out, "Showing the first 50 of 60") {
		t.Errorf("Render does not note the bound:\n%s", out)
	}
}

func TestGrade(t *testing.T) {
	cases := []struct {
		score int
		want  string
	}{
		{100, "A"}, {90, "A"}, {89, "B"}, {75, "B"}, {74, "C"},
		{60, "C"}, {59, "D"}, {40, "D"}, {39, "F"}, {0, "F"},
	}
	for _, c := range cases {
		if got := Grade(c.score); got != c.want {
			t.Errorf("Grade(%d) = %q, want %q", c.score, got, c.want)
		}
	}
}
