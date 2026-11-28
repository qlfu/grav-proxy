package patcher

import "testing"

func TestSetProcessAppUserModelID(t *testing.T) {
	if err := SetProcessAppUserModelID("qlfu.GravProxy.Test"); err != nil {
		t.Fatalf("SetProcessAppUserModelID failed: %v", err)
	}
}
