package opa

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/rego"
)

type Input struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Roles  []string `json:"roles"`
}

type Engine struct {
	mu         sync.RWMutex
	prepared   rego.PreparedEvalQuery
	policyPath string
}

func NewEngine(policyPath string) (*Engine, error) {
	e := &Engine{policyPath: policyPath}
	if err := e.load(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) load() error {
	policy, err := os.ReadFile(e.policyPath)
	if err != nil {
		return fmt.Errorf("read policy: %w", err)
	}

	pq, err := rego.New(
		rego.Query("data.authz.allow"),
		rego.Module(e.policyPath, string(policy)),
	).PrepareForEval(context.Background())
	if err != nil {
		return fmt.Errorf("prepare policy: %w", err)
	}

	e.mu.Lock()
	e.prepared = pq
	e.mu.Unlock()
	return nil
}

func (e *Engine) Reload() error {
	return e.load()
}

func (e *Engine) Eval(ctx context.Context, input Input) (bool, error) {
	e.mu.RLock()
	pq := e.prepared
	e.mu.RUnlock()

	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return false, fmt.Errorf("eval policy: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return false, nil
	}
	allowed, ok := rs[0].Expressions[0].Value.(bool)
	return ok && allowed, nil
}

func WatchPolicy(engine *Engine, path string) {
	var lastMod time.Time
	for {
		info, err := os.Stat(path)
		if err == nil {
			if lastMod.IsZero() {
				lastMod = info.ModTime()
			} else if info.ModTime().After(lastMod) {
				log.Printf("policy changed, reloading %s", path)
				if err := engine.Reload(); err != nil {
					log.Printf("reload failed: %v", err)
				} else {
					log.Printf("policy reloaded")
					lastMod = info.ModTime()
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
}
