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

import (
	"fmt"
	"log"
	"net/http/httputil"
	"net/url"
	"strings"
)

// proxyKey is a composite structure to use as a Golang map key when fetching proxyConfig for an inbound request.
type proxyKey struct {
	Scheme string
	Host   string
}

func (k proxyKey) String() string {
	return k.Scheme + "://" + k.Host
}

// proxyConfig has the origin, upstream, and httputil.ReverseProxy instance that appropriate requests should be
// forwarded to.
type proxyConfig struct {
	origin   *url.URL
	upstream *url.URL
	proxy    *httputil.ReverseProxy
}

// A standard port implies its scheme only when the user omitted the scheme.
func parseProxyURL(raw, defaultScheme string) (*url.URL, error) {
	if strings.Contains(raw, "://") {
		return url.Parse(raw)
	}
	u, err := url.Parse(defaultScheme + "://" + raw)
	if err != nil {
		return nil, err
	}
	switch u.Port() {
	case "80":
		u.Scheme = "http"
	case "443":
		u.Scheme = "https"
	}
	return u, nil
}

// Clients may omit the standard port from their Host header.
func newProxyKey(scheme, host string) proxyKey {
	switch scheme {
	case "http":
		host = strings.TrimSuffix(host, ":80")
	case "https":
		host = strings.TrimSuffix(host, ":443")
	}
	return proxyKey{Scheme: scheme, Host: host}
}

// parseProxyDefinition takes a `origin=upstream` proxy definition and returns a proxyConfig or an error.
func parseProxyDefinition(def string) (proxyConfig, error) {
	var settings proxyConfig

	// split the definition.
	parts := strings.Split(def, "=")
	if len(parts) != 2 {
		return settings, fmt.Errorf("proxy definition must be of form origin=upstream: %s", def)
	}

	origin, err := parseProxyURL(parts[0], "https")
	if err != nil {
		return settings, fmt.Errorf("could not parse origin: %w", err)
	}

	// TODO: I am not sure this is actually needed anymore. When we used to include the base path
	// in the proxyKey, we ensures the origin's path wasnt empty. But I dont believe this is required anymore.
	if origin.Path == "" {
		origin.Path = "/"
	}

	upstream, err := parseProxyURL(parts[1], "http")
	if err != nil {
		return settings, fmt.Errorf("could not parse upstream: %w", err)
	}

	settings.origin = origin
	settings.upstream = upstream
	settings.proxy = httputil.NewSingleHostReverseProxy(upstream)

	log.Printf("creating reverse proxy: %s to %s", origin, upstream)
	return settings, nil
}

func setupProxyConfigs(progArgs programArguments) map[proxyKey]proxyConfig {
	proxyMap := make(map[proxyKey]proxyConfig)
	for _, def := range progArgs.proxies {
		settings, err := parseProxyDefinition(def)
		if err != nil {
			log.Fatal(fmt.Errorf("failed to parse proxy definitions: %w", err))
		}

		proxyMap[newProxyKey(settings.origin.Scheme, settings.origin.Host)] = settings
	}

	// Verify there are no proxies setup to reference other proxies:
	for _, v := range proxyMap {
		if _, ok := proxyMap[newProxyKey(v.upstream.Scheme, v.upstream.Host)]; ok {
			log.Fatalf("proxy definition cannot use upstream which points to another proxy: %v=%v", v.origin, v.upstream)
		}
	}
	return proxyMap
}
