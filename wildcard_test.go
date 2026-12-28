package tldextract

import (
	"strings"
	"testing"
)

func TestWildcardWithLongerRule(t *testing.T) {
	root := &Trie{matches: make(map[string]*Trie)}
	for _, rule := range []string{"*.il", "blogspot.co.il", "*.firenet.ch", "*.svc.firenet.ch"} {
		addTldRule(root, strings.Split(rule, "."), false)
	}
	addTldRule(root, []string{"city", "il"}, true)
	extract := &TLDExtract{rootNode: root}

	for host, want := range map[string]string{
		"www.city.il":          "il",
		"www.a.svc.firenet.ch": "a.svc.firenet.ch",
		"www.kafe.co.il":       "co.il",
		"www.kafe.org.il":      "org.il",
		"www.blogspot.co.il":   "blogspot.co.il",
	} {
		if got := extract.Extract(host).Tld; got != want {
			t.Errorf("%s: got suffix %q, want %q", host, got, want)
		}
	}
}
