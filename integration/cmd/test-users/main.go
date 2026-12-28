// Command test-users fills the running Compose stack with people for trying
// things out, and removes them again. Call it through make:
//
//	make test-users N=50     # test-001 to test-050, enrolled, and test-evaluator
//	make remove-test-users
//
// They all have the same password, which it prints. The password is random and
// kept in secrets/test_users until they are removed.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"github.com/radix54/anon-fb/integration/accounts"
)

// evaluator is the test Evaluator's username.
const evaluator = "test-evaluator"

// testUser matches the usernames this command creates, and only those are
// removed.
var testUser = regexp.MustCompile(`^test-([0-9]{3,}|evaluator)$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "test-users:", err)
		os.Exit(1)
	}
}

// run runs "add <n>" or "remove" on the stack in the parent directory.
func run(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	root, err := filepath.Abs("..")
	if err != nil {
		return err
	}
	stack, err := accounts.Open(root)
	if err != nil {
		return err
	}
	passwordFile := filepath.Join(root, "secrets", "test_users")
	switch {
	case len(args) == 2 && args[0] == "add":
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 1 {
			return errors.New("the number of users (N) must be at least 1")
		}
		return add(ctx, stack, passwordFile, n)
	case len(args) == 1 && args[0] == "remove":
		return remove(stack, passwordFile)
	}
	return errors.New("usage: test-users add <n> | remove")
}

// add creates the first n test Participants and the test Evaluator, unless they
// exist, and enrolls the Participants.
func add(ctx context.Context, stack *accounts.Stack, passwordFile string, n int) error {
	password, err := sharedPassword(passwordFile)
	if err != nil {
		return err
	}
	existing, err := stack.Employees("list")
	if err != nil {
		return err
	}
	client := stack.NewClient(nil)
	if !slices.Contains(existing, evaluator) {
		first, err := stack.Add("evaluator", evaluator)
		if err != nil {
			return err
		}
		if _, err := accounts.Login(ctx, client, accounts.EvaluatorApp, evaluator, first[evaluator], password); err != nil {
			return unfinished(err)
		}
	}
	var missing []string
	for i := range n {
		if name := fmt.Sprintf("test-%03d", i+1); !slices.Contains(existing, name) {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		first, err := stack.Add("participant", missing...)
		if err != nil {
			return err
		}
		for i, name := range missing {
			tokens, err := accounts.Login(ctx, client, accounts.ParticipantApp, name, first[name], password)
			if err != nil {
				return unfinished(err)
			}
			if err := enroll(ctx, client, tokens.Access); err != nil {
				return unfinished(fmt.Errorf("enroll %s: %w", name, err))
			}
			fmt.Fprintf(os.Stderr, "\r%d of %d enrolled", i+1, len(missing))
		}
		fmt.Fprintln(os.Stderr)
	}
	fmt.Printf("Participants: test-001 to test-%03d, enrolled\nEvaluator: %s\nPassword of all: %s\n", n, evaluator, password)
	return nil
}

// unfinished says what to do about an account whose first password is lost.
func unfinished(err error) error {
	return fmt.Errorf("%w\nsome test users are unfinished: run `make remove-test-users`, then try again", err)
}

// enroll asks enrollment-service for a key pair, as the Participant page does.
func enroll(ctx context.Context, client *http.Client, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, accounts.ParticipantSite+"/api/enroll/v1/me", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err == nil && resp.StatusCode != http.StatusCreated {
		err = fmt.Errorf("%d %s", resp.StatusCode, raw)
	}
	return err
}

// remove deletes every test user, and the password they shared.
func remove(stack *accounts.Stack, passwordFile string) error {
	names, err := stack.Employees("list")
	if err != nil {
		return err
	}
	names = slices.DeleteFunc(names, func(name string) bool { return !testUser.MatchString(name) })
	if len(names) > 0 {
		if _, err := stack.Employees(append([]string{"remove"}, names...)...); err != nil {
			return err
		}
	}
	fmt.Printf("%d test users removed\n", len(names))
	if err := os.Remove(passwordFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// sharedPassword returns the password in file, or puts a new random one there.
func sharedPassword(file string) (string, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // a fixed path of this repository
	if errors.Is(err, fs.ErrNotExist) {
		raw = []byte(rand.Text())
		err = os.WriteFile(file, raw, 0o600)
	}
	return string(raw), err
}
