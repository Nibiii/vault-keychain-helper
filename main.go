package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/99designs/keyring"
)

const (
	serviceName = "hashicorp-vault"
	defaultUser = "default"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <store|get|erase>\n", os.Args[0])
		os.Exit(1)
	}

	command := os.Args[1]

	// Open the macOS Keychain
	ring, err := keyring.Open(keyring.Config{
		ServiceName: serviceName,
	})
	if err != nil {
		fatal(err)
	}

	// Use VAULT_ADDR as the 'username' key to support multiple Vault servers.
	// If VAULT_ADDR is empty, use "default".
	key := os.Getenv("VAULT_ADDR")
	if key == "" {
		key = defaultUser
	}

	switch command {
	case "store":
		// Vault passes the token via Stdin
		tokenBytes, err := io.ReadAll(os.Stdin)
		if err != nil {
			fatal(err)
		}
		token := strings.TrimSpace(string(tokenBytes))

		item := keyring.Item{
			Key:  key,
			Data: []byte(token),
			Label: fmt.Sprintf("Vault Token (%s)", key),
			Description: "HashiCorp Vault Authentication Token",
		}

		if err := ring.Set(item); err != nil {
			fatal(err)
		}

	case "get":
		item, err := ring.Get(key)
		if err != nil {
			// If not found, Vault expects no output and exit code 0 usually, 
			// but some helpers return errors. 
			// Standard behavior: if empty, just exit.
			if err == keyring.ErrKeyNotFound {
				os.Exit(0)
			}
			fatal(err)
		}
		fmt.Print(string(item.Data))

	case "erase":
		err := ring.Remove(key)
		if err != nil && err != keyring.ErrKeyNotFound {
			fatal(err)
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", command)
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}