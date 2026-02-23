package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/client-go/rest"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
)

const (
	// octeniumBaseURL is the Octenium DNS API base URL.
	octeniumBaseURL = "https://api.panel.octenium.com"

	// propagationDelay is the time to wait after presenting a record
	// to allow DNS propagation.
	propagationDelay = 60 * time.Second
)

var GroupName = os.Getenv("GROUP_NAME")

func main() {
	if GroupName == "" {
		panic("GROUP_NAME must be specified")
	}

	// This will register our Octenium DNS provider with the webhook serving
	// library, making it available as an API under the provided GroupName.
	cmd.RunWebhookServer(GroupName,
		&octeniumSolver{},
	)
}

// octeniumSolver implements the provider-specific logic needed to
// 'present' an ACME challenge TXT record for the Octenium DNS provider.
// It implements the github.com/cert-manager/cert-manager/pkg/acme/webhook.Solver interface.
type octeniumSolver struct {
	client *http.Client
}

// octeniumConfig is the configuration decoded from the Issuer/ClusterIssuer
// webhook config section. Users set these fields in
// issuer.spec.acme.dns01.providers.webhook.config.
type octeniumConfig struct {
	// APIKey is the Octenium API key used for authentication.
	APIKey string `json:"apiKey"`
	// OrderID is the domain order ID in the Octenium panel.
	OrderID string `json:"orderId"`
}

// dnsRecord represents a single DNS record returned by the Octenium API.
type dnsRecord struct {
	Line  int    `json:"line"`
	Type  string `json:"type"`
	Name  string `json:"name"`
	TTL   int    `json:"ttl"`
	Value string `json:"value"`
}

// listRecordsResponse is the API response structure for listing DNS records.
type listRecordsResponse struct {
	APIStatus   string `json:"api-status"`
	APIResponse struct {
		Records []dnsRecord `json:"records"`
	} `json:"api-response"`
}

// addRecordResponse is the API response structure for adding a DNS record.
type addRecordResponse struct {
	APIStatus   string `json:"api-status"`
	APIResponse struct {
		Record dnsRecord `json:"record"`
	} `json:"api-response"`
}

// deleteRecordResponse is the API response structure for deleting DNS records.
type deleteRecordResponse struct {
	APIStatus   string `json:"api-status"`
	APIResponse struct {
		Deleted struct {
			Count int   `json:"count"`
			Lines []int `json:"lines"`
		} `json:"deleted"`
	} `json:"api-response"`
}

// Name returns the name of this DNS solver, used to reference it on the ACME
// Issuer resource. This should be unique within the group name.
func (c *octeniumSolver) Name() string {
	return "octenium"
}

// Present creates the TXT record for the DNS-01 challenge with the Octenium
// DNS provider API. It adds a TXT record with the challenge key and waits
// for propagation.
// This method tolerates being called multiple times with the same value.
func (c *octeniumSolver) Present(ch *v1alpha1.ChallengeRequest) error {
	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return err
	}

	if cfg.APIKey == "" {
		return fmt.Errorf("octenium: apiKey must be set in solver config")
	}
	if cfg.OrderID == "" {
		return fmt.Errorf("octenium: orderId must be set in solver config")
	}

	// Derive the relative record name by stripping the zone from the FQDN.
	// e.g. ResolvedFQDN = "_acme-challenge.example.com." and ResolvedZone = "example.com."
	// => recordName = "_acme-challenge"
	recordName := extractRecordName(ch.ResolvedFQDN, ch.ResolvedZone)

	// Build form data for the add-record API call.
	data := url.Values{}
	data.Set("order-id", cfg.OrderID)
	data.Set("type", "TXT")
	data.Set("name", recordName)
	data.Set("ttl", "300")
	data.Set("value", ch.Key)

	respBody, err := c.doAPIRequest(cfg.APIKey, "/domains/dns-records/add", data)
	if err != nil {
		return fmt.Errorf("octenium: failed to add TXT record: %v", err)
	}

	var addResp addRecordResponse
	if err := json.Unmarshal(respBody, &addResp); err != nil {
		return fmt.Errorf("octenium: failed to decode add-record response: %v", err)
	}

	if addResp.APIStatus != "success" {
		return fmt.Errorf("octenium: add-record API returned non-success status: %s (body: %s)", addResp.APIStatus, string(respBody))
	}

	fmt.Printf("octenium: successfully added TXT record %q = %q (line %d)\n", recordName, ch.Key, addResp.APIResponse.Record.Line)

	// Wait for DNS propagation.
	time.Sleep(propagationDelay)

	return nil
}

// CleanUp removes the TXT record from the Octenium DNS provider after
// validation. Only the record matching the exact name, type, and value
// from the ChallengeRequest is removed.
func (c *octeniumSolver) CleanUp(ch *v1alpha1.ChallengeRequest) error {
	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return err
	}

	if cfg.APIKey == "" {
		return fmt.Errorf("octenium: apiKey must be set in solver config")
	}
	if cfg.OrderID == "" {
		return fmt.Errorf("octenium: orderId must be set in solver config")
	}

	recordName := extractRecordName(ch.ResolvedFQDN, ch.ResolvedZone)

	// Step 1: List all TXT records to find the matching one.
	records, err := c.listTXTRecords(cfg)
	if err != nil {
		return fmt.Errorf("octenium: failed to list TXT records: %v", err)
	}

	// Step 2: Find the record(s) matching name, type, and value.
	var linesToDelete []string
	for _, rec := range records {
		// Compare names case-insensitively; values must match exactly.
		if strings.EqualFold(rec.Name, recordName) && rec.Type == "TXT" && rec.Value == ch.Key {
			linesToDelete = append(linesToDelete, fmt.Sprintf("%d", rec.Line))
		}
	}

	if len(linesToDelete) == 0 {
		fmt.Printf("octenium: no matching TXT record found for %q = %q, nothing to clean up\n", recordName, ch.Key)
		return nil
	}

	// Step 3: Delete the matching record(s) by line number.
	data := url.Values{}
	data.Set("order-id", cfg.OrderID)
	if len(linesToDelete) == 1 {
		data.Set("line", linesToDelete[0])
	} else {
		for _, line := range linesToDelete {
			data.Add("lines[]", line)
		}
	}

	respBody, err := c.doAPIRequest(cfg.APIKey, "/domains/dns-records/delete", data)
	if err != nil {
		return fmt.Errorf("octenium: failed to delete TXT record: %v", err)
	}

	var delResp deleteRecordResponse
	if err := json.Unmarshal(respBody, &delResp); err != nil {
		return fmt.Errorf("octenium: failed to decode delete-record response: %v", err)
	}

	if delResp.APIStatus != "success" {
		return fmt.Errorf("octenium: delete-record API returned non-success status: %s (body: %s)", delResp.APIStatus, string(respBody))
	}

	fmt.Printf("octenium: successfully deleted %d TXT record(s) for %q\n", delResp.APIResponse.Deleted.Count, recordName)
	return nil
}

// Initialize is called when the webhook first starts. It sets up the HTTP
// client used for Octenium API calls.
func (c *octeniumSolver) Initialize(kubeClientConfig *rest.Config, stopCh <-chan struct{}) error {
	c.client = &http.Client{
		Timeout: 30 * time.Second,
	}
	return nil
}

// listTXTRecords fetches all TXT records for the configured domain from
// the Octenium API.
func (c *octeniumSolver) listTXTRecords(cfg octeniumConfig) ([]dnsRecord, error) {
	data := url.Values{}
	data.Set("order-id", cfg.OrderID)
	data.Add("types[]", "TXT")

	respBody, err := c.doAPIRequest(cfg.APIKey, "/domains/dns-records/list", data)
	if err != nil {
		return nil, err
	}

	var listResp listRecordsResponse
	if err := json.Unmarshal(respBody, &listResp); err != nil {
		return nil, fmt.Errorf("failed to decode list-records response: %v", err)
	}

	if listResp.APIStatus != "success" {
		return nil, fmt.Errorf("list-records API returned non-success status: %s (body: %s)", listResp.APIStatus, string(respBody))
	}

	return listResp.APIResponse.Records, nil
}

// doAPIRequest performs a POST request to the Octenium API with the given
// endpoint path and form-encoded parameters. It sets the required auth header.
func (c *octeniumSolver) doAPIRequest(apiKey, path string, data url.Values) ([]byte, error) {
	reqURL := octeniumBaseURL + path

	req, err := http.NewRequest(http.MethodPost, reqURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("x-api-key", apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("API returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	return body, nil
}

// extractRecordName derives the relative DNS record name by stripping the
// zone suffix from the fully-qualified domain name.
// e.g. "_acme-challenge.example.com." with zone "example.com." => "_acme-challenge"
func extractRecordName(fqdn, zone string) string {
	// Remove the zone suffix (including the leading dot separator).
	name := strings.TrimSuffix(fqdn, zone)
	// Remove any trailing dot left over.
	name = strings.TrimSuffix(name, ".")
	return name
}

// loadConfig is a helper function that decodes JSON configuration into
// the typed octeniumConfig struct.
func loadConfig(cfgJSON *extapi.JSON) (octeniumConfig, error) {
	cfg := octeniumConfig{}
	// Handle the 'base case' where no configuration has been provided.
	if cfgJSON == nil {
		return cfg, nil
	}
	if err := json.Unmarshal(cfgJSON.Raw, &cfg); err != nil {
		return cfg, fmt.Errorf("error decoding solver config: %v", err)
	}
	return cfg, nil
}
