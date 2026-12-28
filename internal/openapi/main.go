// The command openapi fetches the OpenAPI file of a Flawtrail into openapi/openapi.json:
//
//	FLAWTRAIL_TOKEN=… go run ./internal/openapi http://localhost:3000
//
// go generate runs it without an address, so then FLAWTRAIL_URL says which.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/flawtrail/flawtrail-go"
)

const file = "openapi/openapi.json"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	address := os.Getenv("FLAWTRAIL_URL")
	if len(os.Args) > 1 {
		address = os.Args[1]
	}
	if err := fetch(ctx, address, os.Getenv("FLAWTRAIL_TOKEN")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func fetch(ctx context.Context, address, token string) error {
	if address == "" || token == "" {
		return errors.New("say which Flawtrail, with FLAWTRAIL_URL or as an argument, and put the API key of an agent there in FLAWTRAIL_TOKEN")
	}
	c, err := flawtrail.New(address, flawtrail.WithToken(token))
	if err != nil {
		return err
	}
	raw, err := c.OpenAPI(ctx)
	if err != nil {
		return err
	}
	// The file has the address of the server it comes from in it, which is nobody's business.
	raw = bytes.ReplaceAll(raw, []byte(c.Address()), []byte("https://pentest.example.com"))
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return fmt.Errorf("what %s sent isn't an OpenAPI file: %w", c.Address(), err)
	}
	out.WriteByte('\n')
	return os.WriteFile(file, out.Bytes(), 0o644)
}
