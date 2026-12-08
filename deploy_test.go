package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestCleverReachReleasesParentTokenAfterSubaccountAttempt(t *testing.T) {
	for _, scenario := range []struct {
		name, subaccount string
		status           int
	}{
		{"direct", "", http.StatusOK},
		{"agency", "123", http.StatusOK},
		{"agency failure", "123", http.StatusForbidden},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var events []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "POST /oauth/token.php":
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if body["grant_type"] != "client_credentials" || body["client_id"] != "id" || body["client_secret"] != "secret" {
						t.Error("missing client credentials")
					}
					events = append(events, "get parent")
					io.WriteString(w, `{"access_token":"parent-token"}`)
				case "GET /v3/clients/123/token":
					if r.Header.Get("Authorization") != "Bearer parent-token" {
						t.Error("missing parent token")
					}
					events = append(events, "get agency")
					io.WriteString(w, `"agency-token"`)
				case "POST /v3/ssl":
					expectedToken := "Bearer parent-token"
					if scenario.subaccount != "" {
						expectedToken = "Bearer agency-token"
					}
					if r.Header.Get("Authorization") != expectedToken {
						t.Error("incorrect account token")
					}
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if body["cert"] != "full-chain" || body["key"] != "private-key" {
						t.Error("incorrect PEM")
					}
					events = append(events, "upload")
					w.WriteHeader(scenario.status)
					if scenario.status == http.StatusOK {
						io.WriteString(w, `true`)
					} else {
						io.WriteString(w, `{"error":{"key":"private-key"}}`)
					}
				case "DELETE /v3/oauth/token":
					if r.Header.Get("Authorization") != "Bearer parent-token" {
						t.Error("must only revoke the issued parent token")
					}
					events = append(events, "revoke parent")
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			request := &plugin.Request{
				AccessConfigJSON:   `{"clientId":"id","clientSecret":"secret"}`,
				ExtendedConfigJSON: `{"subclientId":"` + scenario.subaccount + `"}`,
				Deploy:             &plugin.DeployPayload{CertificatePEM: "full-chain", PrivateKeyPEM: "private-key"},
			}
			result, err := (&deployer{}).process(t.Context(), request, nil, cleverReachClient{server.Client(), server.URL})
			if scenario.status == http.StatusOK {
				if err != nil || result == nil || result.Deploy == nil {
					t.Fatalf("deployment failed: %v", err)
				}
			} else if result != nil || err == nil || strings.Contains(err.Error(), "private-key") {
				t.Fatalf("expected a sanitized error, got %v", err)
			}
			want := []string{"get parent", "upload", "revoke parent"}
			if scenario.subaccount != "" {
				want = []string{"get parent", "get agency", "upload", "revoke parent"}
			}
			if !reflect.DeepEqual(events, want) {
				t.Fatalf("events = %v", events)
			}
		})
	}
}
