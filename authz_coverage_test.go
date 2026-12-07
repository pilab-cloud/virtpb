package virtpb_test

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	_ "go.pilab.hu/cloud/virtpb/v3/pilab/agent/v2"
	_ "go.pilab.hu/cloud/virtpb/v3/pilab/cli/v1"
	commonv1 "go.pilab.hu/cloud/virtpb/v3/pilab/common/v1"
	_ "go.pilab.hu/cloud/virtpb/v3/pilab/director/v2"
	_ "go.pilab.hu/cloud/virtpb/v3/pilab/events/v1"
	_ "go.pilab.hu/cloud/virtpb/v3/pilab/frontend/v1"
	_ "go.pilab.hu/cloud/virtpb/v3/pilab/network/v2"
	_ "go.pilab.hu/cloud/virtpb/v3/pilab/pivirtd/v1"
	_ "go.pilab.hu/cloud/virtpb/v3/pilab/resource/v1"
)

// unguarded lists the proto packages whose services are not an authorisation
// boundary: pivirtd is the host executor, reachable only on a local unix
// socket, and never learns users or tenants (control-plane-architecture.md
// §2.1). Everything else must be accounted for below.
var unguarded = map[string]bool{
	"pilab.pivirtd.v1":  true,
	"pilab.resource.v1": true,
}

// audited lists the services whose methods all declare an authz rule. A
// service is added here only once every one of its methods carries the
// option: a partial service would be a half-enforced boundary, and the
// interceptor would deny the rest of it.
var audited = map[string]bool{
	"pilab.agent.v2.AgentService":               true,
	"pilab.agent.v2.ISCSIService":               true,
	"pilab.cloud.core.v1.DrsService":            true,
	"pilab.cli.v1.AdminService":                 true,
	"pilab.cli.v1.AuthService":                  true,
	"pilab.cli.v1.DiskService":                  true,
	"pilab.cli.v1.ImageService":                 true,
	"pilab.cli.v1.MonitoringService":            true,
	"pilab.cli.v1.NetworkService":               true,
	"pilab.cli.v1.PublicIPService":              true,
	"pilab.cli.v1.SecurityService":              true,
	"pilab.cli.v1.SnapshotService":              true,
	"pilab.cli.v1.SystemService":                true,
	"pilab.cli.v1.TemplateService":              true,
	"pilab.cli.v1.VMService":                    true,
	"pilab.director.v2.ClusterLifecycleService": true,
	"pilab.director.v2.HostAdminService":        true,
	"pilab.director.v2.NodeService":             true,
	"pilab.director.v2.TaskService":             true,
	"pilab.events.v1.DomainEventService":        true,
	"pilab.frontend.v1.HostService":             true,
	"pilab.frontend.v1.ManagementService":       true,
	"pilab.frontend.v1.TasksService":            true,
	"pilab.network.v2.ClusterBridgeService":     true,
	"pilab.network.v2.DVSService":               true,
	"pilab.network.v2.FlowService":              true,
	"pilab.network.v2.IPAMService":              true,
	"pilab.network.v2.NetworkService":           true,
	"pilab.network.v2.PublicIPService":          true,
	"pilab.network.v2.QoSSecurityService":       true,
	"pilab.network.v2.StatisticsService":        true,
}

// pending lists services that exist but are not audited yet. They carry no
// rule, so the interceptor denies every one of their methods: the safe
// default, not a decision that they need no permission. Each has to be moved
// to audited -- with rules for every method -- before it can be called
// through an enforcement point. This list may only shrink.
var pending = map[string]bool{
	"pilab.cloud.core.v1.BackupService":        true,
	"pilab.cloud.core.v1.DatastoreService":     true,
	"pilab.cloud.core.v1.HaService":            true,
	"pilab.cloud.core.v1.MetricsService":       true,
	"pilab.cloud.core.v1.RbacService":          true,
	"pilab.cli.v1.AuthzService":                true,
	"pilab.core.v1.BgpSdnService":              true,
	"pilab.core.v1.NetworkQoSService":          true,
	"pilab.core.v1.NsxService":                 true,
	"pilab.core.v1.OverlayNetworkService":      true,
	"pilab.core.v1.StorageProvisioningService": true,
	"pilab.director.v2.EventStreamService":     true,
	"pilab.director.v2.InventoryService":       true,
}

var verbs = map[string]bool{
	"get": true, "list": true, "watch": true, "create": true, "update": true,
	"delete": true, "power": true, "console": true, "migrate": true,
	"snapshot": true, "revert": true, "attach": true, "admin": true,
}

// checkRule validates one rule and returns the number of methods checked.
func checkRule(t *testing.T, m protoreflect.MethodDescriptor) {
	t.Helper()
	name := string(m.FullName())
	if !proto.HasExtension(m.Options(), commonv1.E_Authz) {
		t.Errorf("%s: missing (pilab.common.v1.authz) option", name)
		return
	}
	rule, _ := proto.GetExtension(m.Options(), commonv1.E_Authz).(*commonv1.AuthzRule)
	switch rule.GetAuthn() {
	case commonv1.Authn_AUTHN_UNSPECIFIED:
		t.Errorf("%s: authn must be set explicitly", name)
	case commonv1.Authn_AUTHN_USER:
		if rule.GetKind() == "" || !verbs[rule.GetVerb()] {
			t.Errorf("%s: AUTHN_USER needs a kind and a known verb, got kind=%q verb=%q",
				name, rule.GetKind(), rule.GetVerb())
		}
	default:
		if rule.GetKind() != "" || rule.GetVerb() != "" {
			t.Errorf("%s: %s must not set kind/verb", name, rule.GetAuthn())
		}
	}
}

func TestEveryGuardedMethodDeclaresAuthz(t *testing.T) {
	var checked int
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if !strings.HasPrefix(string(fd.Package()), "pilab.") || unguarded[string(fd.Package())] {
			return true
		}
		for i := 0; i < fd.Services().Len(); i++ {
			svc := fd.Services().Get(i)
			name := string(svc.FullName())
			guarded := 0
			for j := 0; j < svc.Methods().Len(); j++ {
				if proto.HasExtension(svc.Methods().Get(j).Options(), commonv1.E_Authz) {
					guarded++
				}
			}
			switch {
			case audited[name]:
				for j := 0; j < svc.Methods().Len(); j++ {
					checkRule(t, svc.Methods().Get(j))
					checked++
				}
			case pending[name]:
				if guarded != 0 {
					t.Errorf("%s is listed in pending but %d of %d methods carry a rule; "+
						"finish the service and move it to audited", name, guarded, svc.Methods().Len())
				}
			default:
				t.Errorf("%s is neither audited nor pending; add it to one list", name)
			}
		}
		return true
	})
	if checked == 0 {
		t.Fatal("no guarded methods found; the registry walk is broken")
	}
	t.Logf("checked %d methods across %d audited services", checked, len(audited))
}

// TestFieldAuthzFieldsHavePresence guards the one way (pilab.common.v1.field_authz)
// can silently misbehave instead of refusing to compile: protoreflect.Message.Has
// only distinguishes "set" from "absent" on fields with presence (message,
// oneof member, proto2 scalar, or proto3 `optional` scalar). Annotate a plain
// proto3 scalar and the pibase interceptor's FieldChecks falls back to
// Has's "non-zero value" rule instead -- a caller who deliberately sets the
// field to its zero value slips past the extra privilege unnoticed. A field
// without presence must not carry the option; failing this test here is far
// cheaper than discovering it in an authorization bypass later.
func TestFieldAuthzFieldsHavePresence(t *testing.T) {
	var checked int
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if !strings.HasPrefix(string(fd.Package()), "pilab.") {
			return true
		}
		rangeMessages(fd.Messages(), func(md protoreflect.MessageDescriptor) {
			fields := md.Fields()
			for i := 0; i < fields.Len(); i++ {
				field := fields.Get(i)
				if !proto.HasExtension(field.Options(), commonv1.E_FieldAuthz) {
					continue
				}
				checked++
				rule, _ := proto.GetExtension(field.Options(), commonv1.E_FieldAuthz).(*commonv1.FieldAuthzRule)
				name := string(field.FullName())
				if rule.GetVerb() == "" {
					t.Errorf("%s: (pilab.common.v1.field_authz) needs a non-empty verb", name)
				}
				if !field.HasPresence() {
					t.Errorf("%s: field_authz on a field without presence (add `optional`, or drop the option)", name)
				}
			}
		})
		return true
	})
	t.Logf("checked %d field_authz declarations", checked)
}

// rangeMessages calls f on every message in ms and, recursively, on every
// message nested inside each of them (map entries carry field_authz just as
// validly as a top-level request).
func rangeMessages(ms protoreflect.MessageDescriptors, f func(protoreflect.MessageDescriptor)) {
	for i := 0; i < ms.Len(); i++ {
		md := ms.Get(i)
		f(md)
		rangeMessages(md.Messages(), f)
	}
}
