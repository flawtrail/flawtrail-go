package flawtrail_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/flawtrail/flawtrail-go"
	"github.com/flawtrail/flawtrail-go/secrets"
	"github.com/flawtrail/flawtrail-go/signin"
	"github.com/flawtrail/flawtrail-go/signin/keystore"
)

func Example() {
	ctx := context.Background()
	client, err := flawtrail.New("https://pentest.example.com", flawtrail.WithToken(os.Getenv("FLAWTRAIL_TOKEN")))
	if err != nil {
		log.Fatal(err)
	}
	engagements, err := client.Engagements(ctx, flawtrail.EngagementQuery{})
	if err != nil {
		log.Fatal(err)
	}
	for _, e := range engagements {
		fmt.Println(e.Code, e.Title)
	}
}

func ExampleClient_Submit() {
	var client *flawtrail.Client // from flawtrail.New
	sent, err := client.Submit(context.Background(), "the id of the engagement", flawtrail.NewFinding{
		Title:       "Any customer can read the orders of others",
		Severity:    flawtrail.High,
		CWE:         "639",
		Affected:    []string{"GET /api/orders/{id}"},
		Description: flawtrail.Markdown("The API checks **who** calls, but not whose order it is."),
		Evidence: []flawtrail.Evidence{{
			Kind:     flawtrail.HTTP,
			Caption:  "The order of somebody else",
			Request:  "GET /api/orders/7 HTTP/1.1\nHost: app.example",
			Response: "HTTP/1.1 200 OK",
		}},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(sent.State, sent.Message)
}

func ExampleClient_Log() {
	var client *flawtrail.Client // from flawtrail.New
	day := time.Date(2027, time.February, 9, 0, 0, 0, 0, time.Local)
	// It fetches the next page when you get there.
	for entry, err := range client.Log(context.Background(), "the id of the engagement", flawtrail.LogQuery{From: day, To: day.AddDate(0, 0, 1)}) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(entry.StartedAt, entry.Tool, entry.Target)
	}
}

func ExampleClient_AddLog() {
	var client *flawtrail.Client // from flawtrail.New
	command, _ := secrets.Hide("curl -u admin:hunter2 https://app.example")
	_, err := client.AddLog(context.Background(), "the id of the engagement", flawtrail.NewLogEntry{
		// With a key of your own, sending it twice makes one entry.
		Key:       "my-scanner-0001",
		StartedAt: time.Now(),
		Tool:      "curl",
		Command:   command,
		Target:    "https://app.example",
	})
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleError() {
	var client *flawtrail.Client // from flawtrail.New
	_, err := client.Finding(context.Background(), "the id of a finding")
	var refused *flawtrail.Error
	var away *flawtrail.Unreachable
	switch {
	case flawtrail.StatusOf(err) == http.StatusNotFound:
		fmt.Println("no such finding, or out of reach")
	case errors.As(err, &refused):
		fmt.Println("the server says:", refused.Message)
	case errors.As(err, &away):
		fmt.Println("no connection:", err)
	}
}

// Somebody signs in once, and the keys stay in the password store of the computer.
func Example_signIn() {
	ctx := context.Background()
	store := keystore.New("my-scanner", "pentest.example.com", "/home/me/.cache/my-scanner.lock")
	if _, err := store.Load(); errors.Is(err, signin.ErrNoKeys) {
		keys, err := signin.SignIn(ctx, signin.Config{Address: "https://pentest.example.com", App: "My scanner"})
		if err != nil {
			log.Fatal(err)
		}
		if err := store.Save(keys); err != nil {
			log.Fatal(err)
		}
	}
	client, err := flawtrail.New("https://pentest.example.com", flawtrail.WithTokenSource(signin.NewSource(store, nil)))
	if err != nil {
		log.Fatal(err)
	}
	me, err := client.Me(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(me.Name)
}
