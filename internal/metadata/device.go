package metadata

import (
	"context"
	"errors"
	"fmt"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/mozillazg/ptcpdump/internal/log"
	"github.com/mozillazg/ptcpdump/internal/types"
	"math"
	"net"
	"runtime"
	"sort"
	"sync"
)

type DeviceCache struct {
	nscache  *NetNsCache
	allLinks map[uint32][]net.Interface
	// attached is the set of devices ptcpdump actually attaches to. It is
	// used to resolve the device of an event whose network namespace is
	// unknown (tc/cgroup events without process info) when the ifindex
	// exists in several network namespaces.
	attached map[uint32]map[int]bool
	lock     sync.RWMutex
}

var dummyMac, _ = net.ParseMAC("00:00:00:00:00:00")

func NewDeviceCache(nscache *NetNsCache) *DeviceCache {
	return &DeviceCache{
		nscache:  nscache,
		allLinks: make(map[uint32][]net.Interface),
		attached: make(map[uint32]map[int]bool),
		lock:     sync.RWMutex{},
	}
}

func (d *DeviceCache) Start(ctx context.Context) error {
	if err := d.init(); err != nil {
		return err
	}
	return nil
}

func (d *DeviceCache) init() error {
	for _, ns := range d.nscache.nsStore {
		_, err := d.getDevicesFromNetNs(ns)
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *DeviceCache) GetDevices(devNames []string, netNsPaths []string) (*types.Interfaces, error) {
	var nsList []*types.NetNs
	interfaces := types.NewInterfaces()

	if len(netNsPaths) > 0 {
		for _, p := range netNsPaths {
			ns, err := d.nscache.GetOrFetchByPath(p)
			if err != nil {
				return nil, err
			}
			nsList = append(nsList, ns)
		}
	} else {
		for _, ns := range d.nscache.nsStore {
			nsList = append(nsList, ns)
		}
	}

	if len(devNames) > 0 {
		for _, ns := range nsList {
			for _, name := range devNames {
				dev, err := d.getDeviceFromNetNs(name, ns)
				if err != nil {
					if !errors.Is(err, types.ErrDeviceNotFound) {
						return nil, err
					}
					return nil, fmt.Errorf("%s: No such device exists", name)
				}
				interfaces.Add(*dev)
			}
		}
	} else {
		for _, ns := range nsList {
			devices, err := d.getDevicesFromNetNs(ns)
			if err != nil {
				return nil, err
			}
			for _, dev := range devices {
				interfaces.Add(dev)
			}
		}
	}

	for _, dev := range interfaces.Devs() {
		d.markAttached(dev)
	}

	return interfaces, nil
}

// markAttached records a device ptcpdump attaches to. The devices are only
// used to prefer the right one when an event doesn't carry a network
// namespace and the ifindex exists in several namespaces.
func (d *DeviceCache) markAttached(dev types.Device) {
	if dev.NetNs == nil {
		return
	}
	d.lock.Lock()
	defer d.lock.Unlock()

	inode := dev.NetNs.Inode()
	if d.attached[inode] == nil {
		d.attached[inode] = make(map[int]bool)
	}
	d.attached[inode][dev.Ifindex] = true
}

func (d *DeviceCache) deviceFromLinkLocked(inode uint32, ifindex int) (types.Device, bool) {
	ns, err := d.nscache.Get(inode)
	if err != nil {
		return types.Device{}, false
	}
	for _, dev := range d.allLinks[inode] {
		if dev.Index != ifindex {
			continue
		}
		return types.Device{
			Name:    dev.Name,
			Ifindex: ifindex,
			NoMac:   interfaceNoMac(dev),
			NetNs:   ns,
		}, true
	}
	return types.Device{}, false
}

func (d *DeviceCache) Add(netNsInode uint32, ifindex uint32, name string) {
	_, ok := d.GetByIfindex(int(ifindex), netNsInode)
	if ok {
		return
	}

	d.lock.Lock()
	defer d.lock.Unlock()

	d.allLinks[netNsInode] = append(d.allLinks[netNsInode], net.Interface{
		Index:        int(ifindex),
		Name:         name,
		HardwareAddr: dummyMac,
	})
}

func (d *DeviceCache) GetByIfindex(ifindex int, netNsInode uint32) (types.Device, bool) {
	d.lock.RLock()
	defer d.lock.RUnlock()

	ns, err := d.nscache.Get(netNsInode)
	if err != nil {
		ns = types.NewNetNsWithInode(netNsInode)
	}

	for inode, links := range d.allLinks {
		if netNsInode != inode {
			continue
		}
		for _, dev := range links {
			if dev.Index == ifindex {
				return types.Device{
					Name:    dev.Name,
					Ifindex: ifindex,
					NoMac:   interfaceNoMac(dev),
					NetNs:   ns,
				}, true
			}
		}
	}
	for _, links := range d.allLinks {
		for _, dev := range links {
			if dev.Index == ifindex {
				return types.Device{
					Name:    dev.Name,
					Ifindex: ifindex,
					NoMac:   interfaceNoMac(dev),
					NetNs:   ns,
				}, true
			}
		}
	}

	return types.NewDummyDevice(ifindex, ns), false
}

// GetByKnownIfindex returns the known device with the given ifindex.
//
// The same ifindex can exist in several network namespaces and some backends
// (tc, cgroup-skb) don't carry the network namespace of the packet in the
// event, so devices from netNsInode are preferred and devices from other
// network namespaces are used only as a fallback. The fallback is
// deterministic (sorted by network namespace inode) so the same packet is
// always annotated with the same device name.
func (d *DeviceCache) GetByKnownIfindex(ifindex int, netNsInode uint32) (types.Device, bool) {
	d.lock.RLock()
	defer d.lock.RUnlock()

	if dev, ok := d.getByKnownIfindexLocked(ifindex, netNsInode, true); ok {
		return dev, true
	}
	return d.getByKnownIfindexLocked(ifindex, netNsInode, false)
}

func (d *DeviceCache) getByKnownIfindexLocked(ifindex int, netNsInode uint32, onlyNetNs bool) (
	types.Device, bool) {
	// The event doesn't carry a network namespace: prefer the devices we
	// actually attached to, then fall back to the deterministic order.
	if !onlyNetNs && len(d.attached) > 0 {
		inodes := make([]uint32, 0, len(d.attached))
		for inode := range d.attached {
			inodes = append(inodes, inode)
		}
		sort.Slice(inodes, func(i, j int) bool { return inodes[i] < inodes[j] })
		for _, inode := range inodes {
			if !d.attached[inode][ifindex] {
				continue
			}
			if dev, ok := d.deviceFromLinkLocked(inode, ifindex); ok {
				return dev, true
			}
		}
	}

	inodes := make([]uint32, 0, len(d.allLinks))
	for inode := range d.allLinks {
		if onlyNetNs && inode != netNsInode {
			continue
		}
		inodes = append(inodes, inode)
	}
	sort.Slice(inodes, func(i, j int) bool { return inodes[i] < inodes[j] })

	for _, inode := range inodes {
		if dev, ok := d.deviceFromLinkLocked(inode, ifindex); ok {
			return dev, true
		}
	}

	if onlyNetNs {
		return types.Device{}, false
	}
	return types.NewDummyDevice(ifindex, nil), false
}

func (d *DeviceCache) getDeviceFromNetNs(name string, ns *types.NetNs) (*types.Device, error) {
	devices, err := d.getDevicesFromNetNs(ns)
	if err != nil {
		return nil, err
	}
	for _, device := range devices {
		if device.Name == name {
			return &device, nil
		}
	}
	return nil, types.ErrDeviceNotFound
}

func (d *DeviceCache) getDevicesFromNetNs(ns *types.NetNs) (devices map[int]types.Device, err error) {
	var finalErr error
	devices = map[int]types.Device{}

	err = ns.Do(func() {
		interfaces, err := d.getAllLinks(ns.Inode())
		if err != nil {
			finalErr = fmt.Errorf("error getting interfaces: %w", err)
			return
		}
		for _, interf := range interfaces {
			devices[interf.Index] = types.Device{
				Name:    interf.Name,
				Ifindex: interf.Index,
				NoMac:   interfaceNoMac(interf),
				NetNs:   ns,
			}
		}
		return
	})
	if finalErr != nil {
		return nil, finalErr
	}

	log.Infof("got devices from %s: %v", ns, devices)

	return devices, err
}

func (d *DeviceCache) getAllLinks(inode uint32) ([]net.Interface, error) {
	d.lock.Lock()
	defer d.lock.Unlock()

	if d.allLinks[inode] == nil {
		links, err := net.Interfaces()
		if err != nil {
			return nil, fmt.Errorf("error getting interfaces: %w", err)
		}
		d.allLinks[inode] = links
	}

	return d.allLinks[inode], nil
}

func NewNgInterface(dev types.Device, filter string, index int) pcapgo.NgInterface {
	comment := fmt.Sprintf("ifIndex: %d", dev.Ifindex)
	if dev.NetNs != nil {
		comment = fmt.Sprintf("%s, netNsInode: %d, netNsPath: %s",
			comment, dev.NetNs.Inode(), dev.NetNs.Path())
	}
	return pcapgo.NgInterface{
		Name:       dev.Name,
		Comment:    comment,
		Filter:     filter,
		OS:         runtime.GOOS,
		LinkType:   layers.LinkTypeEthernet,
		SnapLength: uint32(math.MaxUint16),
		//TimestampResolution: 9,
	}
}

func NewDummyNgInterface(index int, filter string) pcapgo.NgInterface {
	return pcapgo.NgInterface{
		Name:       fmt.Sprintf("dummy-%d", index),
		Filter:     filter,
		OS:         runtime.GOOS,
		LinkType:   layers.LinkTypeEthernet,
		SnapLength: uint32(math.MaxUint16),
		//TimestampResolution: 9,
	}
}

func interfaceNoMac(dev net.Interface) bool {
	return len(dev.HardwareAddr) == 0 && (dev.Flags&net.FlagLoopback) == 0
}
