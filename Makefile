PORT ?= 9137
.PHONY: build release run test harness loop demo
build:   ; cargo build
release: ; cargo build --release
test:    ; cargo test
harness: ; ./scripts/harness.sh
# Re-run the harness (up to 10x) until green — fix, save, it picks the change up.
loop:    ; @for i in 1 2 3 4 5 6 7 8 9 10; do echo "── loop $$i ──"; ./scripts/harness.sh && exit 0; sleep 2; done; exit 1
run:     ; cargo run --release --bin sentinel -- serve --addr 127.0.0.1:$(PORT) --load examples/vulnerable-app.yml --load examples/clean-app.yml --load examples/self-test.yml --load examples/ci-showcase.yml $(foreach f,$(wildcard examples/vantage/*.yml),--load $(f))
