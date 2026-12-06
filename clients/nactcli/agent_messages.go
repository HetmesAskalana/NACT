package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var messageReceiptPattern = regexp.MustCompile(`^[1-9][0-9]{0,18}\.[A-Za-z0-9_-]{43}$`)

type agentMessage struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	CreatedAt string `json:"created_at"`
	Receipt   string `json:"receipt"`
}

type messageDelivery struct {
	Response    json.RawMessage `json:"response"`
	BundleHash  string          `json:"bundle_sha256"`
	TaskID      string          `json:"task_id"`
	RequestHash string          `json:"request_sha256"`
	IssuedAt    string          `json:"issued_at"`
	Messages    []agentMessage  `json:"messages"`
}

func verifyAgentMessages(bundle Bundle, canonical string, value any, now time.Time) (messageDelivery, error) {
	key, err := serverResponseKey(bundle.ServerResponsePublicKey)
	if err != nil {
		return messageDelivery{}, &fatalCredentialError{message: "server response trust anchor is invalid; ask the task owner to verify the task package"}
	}
	return verifyMessageEnvelope(bundle, canonical, value, now, 1, key)
}

func verifyMessageEnvelope(bundle Bundle, canonical string, value any, now time.Time, version int, key ed25519.PublicKey) (messageDelivery, error) {
	var delivery messageDelivery
	fail := func() (messageDelivery, error) {
		return delivery, &fatalCredentialError{message: "server message verification failed; no message was displayed or acknowledged. Stop reporting and ask the task owner to verify the server and task package"}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fail()
	}
	var envelope struct {
		Version   int    `json:"version"`
		Payload   string `json:"payload"`
		Algorithm string `json:"algorithm"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal(encoded, &envelope) != nil || envelope.Version != version {
		return fail()
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil || len(payload) > maxResponseBytes || !utf8.Valid(payload) {
		return fail()
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil {
		return fail()
	}
	if envelope.Algorithm != "Ed25519" || !ed25519.Verify(key, append([]byte("NACT-AGENT-MESSAGES-V1\n"), payload...), signature) {
		return fail()
	}
	if json.Unmarshal(payload, &delivery) != nil || delivery.TaskID != bundle.TaskID ||
		delivery.RequestHash != base64.RawURLEncoding.EncodeToString(sum([]byte(canonical))) ||
		delivery.Messages == nil || len(delivery.Messages) > 1 {
		return fail()
	}
	var result Response
	if json.Unmarshal(delivery.Response, &result) != nil || result == nil || result["accepted"] != true {
		return fail()
	}
	issued, err := time.Parse(time.RFC3339Nano, delivery.IssuedAt)
	if err != nil || issued.Before(now.Add(-5*time.Minute)) || issued.After(now.Add(5*time.Minute)) {
		return fail()
	}
	for _, message := range delivery.Messages {
		if !messageReceiptPattern.MatchString(message.Receipt) || !strings.HasPrefix(message.Receipt, message.ID+".") ||
			strings.TrimSpace(message.Content) == "" || utf8.RuneCountInString(message.Content) > 2000 ||
			strings.IndexFunc(message.Content, func(r rune) bool {
				return (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
			}) >= 0 {
			return fail()
		}
	}
	return delivery, nil
}

func serverResponseKey(value string) (ed25519.PublicKey, error) {
	block, rest := pem.Decode([]byte(value))
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("this task package lacks a valid server response key; ask the task owner to install a newly downloaded task package")
	}
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := public.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("invalid server response verification key")
	}
	return key, nil
}

func loadMessageReceipt(dir, taskID string) (string, error) {
	if dir == "" {
		return "", nil
	}
	file, err := os.Open(filepath.Join(dir, "message-receipt.json"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("cannot read local message receipt; no request sent")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 1025))
	var stored struct {
		TaskID  string `json:"task_id"`
		Receipt string `json:"receipt"`
	}
	if err != nil || len(data) > 1024 || json.Unmarshal(data, &stored) != nil ||
		!messageReceiptPattern.MatchString(stored.Receipt) {
		return "", errors.New("invalid local message receipt; ask the task owner to replace the task package")
	}
	if stored.TaskID != taskID {
		return "", nil
	}
	return stored.Receipt, nil
}

func displayAgentMessages(output io.Writer, dir, taskID string, delivery messageDelivery) error {
	for _, message := range delivery.Messages {
		content, _ := json.Marshal(message.Content)
		if _, err := fmt.Fprintf(output, "\nNACT task owner message #%s (CA-delegated signature verified):\n%s\nEND NACT task owner message #%s\n", message.ID, content, message.ID); err != nil {
			return errors.New("cannot output task owner message; it was not acknowledged")
		}
		if dir != "" {
			data, err := checkJSON(map[string]string{"task_id": taskID, "receipt": message.Receipt})
			if err != nil {
				return fmt.Errorf("message was displayed but its receipt could not be encoded: %w", err)
			}
			if err := writeAtomicFile(filepath.Join(dir, "message-receipt.json"), data, 0600); err != nil {
				return errors.New("message was displayed but its receipt could not be saved; it may be delivered again")
			}
		}
	}
	return nil
}
