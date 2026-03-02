package main

import (
	"log"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func attachBPFToInterfaces(objs *testObjects) []*netlink.BpfFilter {
	var attachedFilters []*netlink.BpfFilter

	links, err := netlink.LinkList()
	if err != nil {
		log.Fatalf("failed to list links: %v", err)
	}

	for _, link := range links {
		attrs := link.Attrs()

		qdisc := &netlink.GenericQdisc{
			QdiscAttrs: netlink.QdiscAttrs{
				LinkIndex: attrs.Index,
				Handle:    netlink.MakeHandle(0xffff, 0),
				Parent:    netlink.HANDLE_CLSACT,
			},
			QdiscType: "clsact",
		}

		if err := netlink.QdiscAdd(qdisc); err != nil {
			// Logged but non-fatal
		}

		directions := []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS}
		for _, dir := range directions {
			filter := &netlink.BpfFilter{
				FilterAttrs: netlink.FilterAttrs{
					LinkIndex: attrs.Index,
					Parent:    dir,
					Handle:    netlink.MakeHandle(0, 1),
					Protocol:  unix.ETH_P_ALL,
					Priority:  1,
				},
				Fd:           objs.ClsMain.FD(),
				Name:         "cls_main",
				DirectAction: true,
			}

			if err := netlink.FilterAdd(filter); err != nil {
				log.Printf("failed to attach to %s (dir %d): %v", attrs.Name, dir, err)
				continue
			}
			attachedFilters = append(attachedFilters, filter)
		}
		log.Printf("Monitoring: %s", attrs.Name)
	}
	return attachedFilters
}

func cleanupFilters(filters []*netlink.BpfFilter) {
	for _, f := range filters {
		netlink.FilterDel(f)
	}
}
