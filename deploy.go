package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type cleverReachClient struct {
	http    *http.Client
	baseURL string
}

func (d *deployer) Process(ctx context.Context, input *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	client := cleverReachClient{
		baseURL: "https://rest.cleverreach.com",
		http:    &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	return d.process(ctx, input, logger, client)
}

func (*deployer) process(ctx context.Context, input *plugin.Request, logger *slog.Logger, client cleverReachClient) (*plugin.Result, error) {
	if input == nil || input.Deploy == nil || strings.TrimSpace(input.Deploy.PrivateKeyPEM) == "" || strings.TrimSpace(input.Deploy.CertificatePEM) == "" {
		return nil, errors.New("certificate and private key are required")
	}
	var credentials struct {
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
	}
	if err := json.Unmarshal([]byte(input.AccessConfigJSON), &credentials); err != nil || strings.TrimSpace(credentials.ClientID) == "" || strings.TrimSpace(credentials.ClientSecret) == "" {
		return nil, errors.New("CleverReach OAuth client ID and secret are required")
	}
	var options struct {
		SubclientID string `json:"subclientId"`
	}
	if input.ExtendedConfigJSON != "" && json.Unmarshal([]byte(input.ExtendedConfigJSON), &options) != nil {
		return nil, errors.New("invalid CleverReach deployment options")
	}
	clientID := strings.TrimSpace(options.SubclientID)
	if clientID == "." || clientID == ".." || strings.Contains(clientID, "/") {
		return nil, errors.New("invalid CleverReach subaccount client ID")
	}

	auth := map[string]string{"grant_type": "client_credentials", "client_id": credentials.ClientID, "client_secret": credentials.ClientSecret}
	data, err := client.request(ctx, http.MethodPost, "/oauth/token.php", "", auth)
	if err != nil {
		return nil, fmt.Errorf("CleverReach OAuth authentication failed: %w", err)
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(data, &token); err != nil || strings.TrimSpace(token.AccessToken) == "" {
		return nil, errors.New("CleverReach did not return an OAuth access token")
	}

	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := client.request(cleanup, http.MethodDelete, "/v3/oauth/token", token.AccessToken, nil); err != nil && logger != nil {
			logger.Warn("CleverReach OAuth token cleanup failed")
		}
	}()

	deployToken := token.AccessToken
	if clientID != "" {
		data, err := client.request(ctx, http.MethodGet, "/v3/clients/"+url.PathEscape(clientID)+"/token", token.AccessToken, nil)
		if err != nil {
			return nil, fmt.Errorf("CleverReach subaccount authentication failed: %w", err)
		}
		if err := json.Unmarshal(data, &deployToken); err != nil || strings.TrimSpace(deployToken) == "" {
			return nil, errors.New("CleverReach did not return a subaccount access token")
		}
	}

	payload := map[string]string{"cert": input.Deploy.CertificatePEM, "key": input.Deploy.PrivateKeyPEM}
	data, err = client.request(ctx, http.MethodPost, "/v3/ssl", deployToken, payload)
	if err != nil {
		return nil, fmt.Errorf("CleverReach certificate upload failed: %w", err)
	}
	if !confirmedUpload(data) {
		return nil, errors.New("CleverReach did not confirm the certificate upload")
	}
	if logger != nil {
		logger.Info("CleverReach certificate deployed")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}

func confirmedUpload(data []byte) bool {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return true
	}
	var result any
	if err := json.Unmarshal(data, &result); err != nil {
		return false
	}
	switch value := result.(type) {
	case bool:
		return value
	case map[string]any:
		return value["error"] == nil
	default:
		return true
	}
}

func (c cleverReachClient) request(ctx context.Context, method, path, token string, body any) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, errors.New("could not encode CleverReach request")
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, payload)
	if err != nil {
		return nil, errors.New("could not construct CleverReach request")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("CleverReach request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("CleverReach API returned HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, errors.New("could not read CleverReach response")
	}
	return data, nil
}
