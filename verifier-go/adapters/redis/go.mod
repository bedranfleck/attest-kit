module github.com/bedranfleck/attest-kit/verifier-go/adapters/redis

go 1.24.3

require (
	github.com/bedranfleck/attest-kit/verifier-go v0.0.0
	github.com/redis/go-redis/v9 v9.7.3
)

require (
	github.com/cespare/xxhash/v2 v2.2.0 // indirect
	github.com/dgryski/go-rendezvous v0.0.0-20200823014737-9f7001d12a5f // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace github.com/bedranfleck/attest-kit/verifier-go => ../..
