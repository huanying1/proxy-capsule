package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestProfilesSelectNewestAcrossFormats(t *testing.T) {
	directory := t.TempDir()
	base := time.Unix(1730000000, 0)
	for name, hours := range map[string]time.Duration{
		"old.yaml": 1, "new.ovpn": 5, "tie.OVPN": 3, "tie.YML": 3, "ignore.txt": 9,
	} {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		mtime := base.Add(hours * time.Hour)
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	items, err := listProfiles(directory)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"new.ovpn", "tie.YML", "tie.OVPN", "old.yaml"}
	if len(items) != len(want) {
		t.Fatalf("got %d profiles, want %d", len(items), len(want))
	}
	for i, name := range want {
		if items[i].Name != name {
			t.Fatalf("profile %d = %s, want %s", i, items[i].Name, name)
		}
	}
	selected, err := chooseProfile("", directory)
	if err != nil || selected.Format != "openvpn" || selected.Name != "new.ovpn" {
		t.Fatalf("newest selection = %+v, err %v", selected, err)
	}
}

const syntheticClash = `allow-lan: true
bind-address: 0.0.0.0
port: 8080
socks-port: 8081
mixed-port: 8082
external-controller: 0.0.0.0:9090
external-controller-pipe: example
tun: {enable: true, auto-route: true}
listeners: [{name: external, type: mixed, port: 9092, listen: 0.0.0.0}]
ui: sample
mode: rule
dns: {enable: true, listen: "0.0.0.0:5353", nameserver: ["1.1.1.1"]}
hosts: {portal.example.test: ["192.0.2.3"]}
proxies: [{name: example, type: ss, server: 192.0.2.1, port: 443, cipher: aes-128-gcm, password: placeholder}]
proxy-groups: [{name: Company, type: select, proxies: [example, DIRECT]}]
rules: ["DOMAIN,git.example.test,Company", "MATCH,DIRECT"]
`

func storeClash(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile space.yaml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClashIsolationKeepsRoutingWithoutOtherListeners(t *testing.T) {
	encoded, err := isolatedClashProfile(storeClash(t, syntheticClash), 43210)
	if err != nil {
		t.Fatal(err)
	}
	var output map[string]any
	if err := yaml.Unmarshal(encoded, &output); err != nil {
		t.Fatal(err)
	}
	dns := output["dns"].(map[string]any)
	if dns["listen"] != nil || dns["enable"] != true {
		t.Fatalf("DNS settings incorrectly isolated")
	}
	if output["mixed-port"] != 43210 || output["bind-address"] != "127.0.0.1" ||
		output["allow-lan"] != false || output["external-controller"] != "" ||
		output["tun"].(map[string]any)["enable"] != false {
		t.Fatalf("proxy is not isolated")
	}
	for _, key := range []string{"port", "socks-port", "external-controller-pipe", "listeners", "ui"} {
		if _, exists := output[key]; exists {
			t.Fatalf("external option retained: %s", key)
		}
	}
	if len(output["proxies"].([]any)) != 1 || len(output["proxy-groups"].([]any)) != 1 ||
		output["rules"].([]any)[0] != "DOMAIN,git.example.test,Company" || output["hosts"] == nil {
		t.Fatalf("profile routing changed")
	}
}

func TestClashRejectsProvidersAndAdditionalDocuments(t *testing.T) {
	cases := map[string]string{
		"rule-providers: {remote: {type: http, url: 'http://example.test/rules'}}\n": "profile_unsupported",
		"\n---\nmode: global\n": "profile_invalid",
	}
	for appendage, code := range cases {
		_, err := isolatedClashProfile(storeClash(t, syntheticClash+appendage), 43210)
		var reported publicError
		if !errors.As(err, &reported) || string(reported) != code {
			t.Fatalf("want code %s, got %v", code, err)
		}
	}
}

func TestListenerRequiresExpectedOwnerAndLoopback(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	if !ownsLoopbackListener(os.Getpid(), port) || ownsLoopbackListener(0, port) {
		t.Fatalf("listener ownership was not verified")
	}
}

func TestGeodataSeedCopiesOnlyKnownAssets(t *testing.T) {
	source, work := t.TempDir(), t.TempDir()
	input := filepath.Join(source, "geosite.dat")
	if err := os.WriteFile(input, []byte("test geodata"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "config.yaml"), []byte("ignored"), 0600); err != nil {
		t.Fatal(err)
	}
	seedGeodata(work, []string{source})
	files, err := os.ReadDir(work)
	if err != nil || len(files) != 1 || files[0].Name() != "GeoSite.dat" {
		t.Fatalf("unexpected staged files: %v, err = %v", files, err)
	}
	output := filepath.Join(work, "GeoSite.dat")
	if content, err := os.ReadFile(output); err != nil || string(content) != "test geodata" {
		t.Fatalf("staged asset did not preserve its data")
	}
	if err := os.WriteFile(output, []byte("local change"), 0600); err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(input); err != nil || string(content) != "test geodata" {
		t.Fatalf("staged asset shared storage with source")
	}
}
