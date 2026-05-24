module talos-yubikey-signerd

go 1.26.1

require (
	github.com/go-piv/piv-go/v2 v2.6.0
	github.com/siderolabs/talos/pkg/machinery v1.14.0-alpha.0
	google.golang.org/grpc v1.80.0
	google.golang.org/protobuf v1.36.12-0.20260120151049-f2248ac996af
)

require (
	github.com/planetscale/vtprotobuf v0.6.1-0.20250313105119-ba97887b0a25 // indirect
	golang.org/x/crypto v0.50.0 // indirect
	golang.org/x/net v0.53.0 // indirect
	golang.org/x/sys v0.43.0 // indirect
	golang.org/x/text v0.36.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260414002931-afd174a4e478 // indirect
)

// Use the local talos checkout for the generated SignerService bindings.
// Production builds would consume a tagged Talos release once this lands.
replace github.com/siderolabs/talos/pkg/machinery => ../talos/pkg/machinery
