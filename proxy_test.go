// MIT License
//
// Copyright (c) 2021 Curtis La Graff
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package main

import "testing"

func TestProxyPortSchemes(t *testing.T) {
	for _, tc := range []struct{ def, origin, upstream string }{
		{"origin:80=upstream:443", "http://origin:80/", "https://upstream:443"},
		{"origin:443=upstream:80", "https://origin:443/", "http://upstream:80"},
		{"https://origin:80=http://upstream:443", "https://origin:80/", "http://upstream:443"},
		{"origin=httpbin:8080", "https://origin/", "http://httpbin:8080"},
		{"origin:8080=upstream:8443", "https://origin:8080/", "http://upstream:8443"},
		{"[::1]:80=[::2]:443/path", "http://[::1]:80/", "https://[::2]:443/path"},
	} {
		config, err := parseProxyDefinition(tc.def)
		if err != nil {
			t.Errorf("%s: %v", tc.def, err)
			continue
		}
		if config.origin.String() != tc.origin || config.upstream.String() != tc.upstream {
			t.Errorf("%s: got %s and %s, want %s and %s", tc.def, config.origin, config.upstream, tc.origin, tc.upstream)
		}
	}
}

func TestStandardPortLookup(t *testing.T) {
	proxies := setupProxyConfigs(programArguments{proxies: stringList{"origin:80=upstream:443", "other:443=backend"}})
	for _, tc := range []struct {
		scheme, host string
		found        bool
	}{
		{"http", "origin", true},
		{"http", "origin:80", true},
		{"http", "origin:8080", false},
		{"https", "other", true},
		{"https", "other:443", true},
		{"http", "other", false},
	} {
		if _, ok := proxies[newProxyKey(tc.scheme, tc.host)]; ok != tc.found {
			t.Errorf("lookup for %s://%s = %t, want %t", tc.scheme, tc.host, ok, tc.found)
		}
	}
}
