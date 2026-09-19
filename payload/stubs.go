package main

import "rhkwp/protocol"

func cmdWall(args map[string]any) (bool, any)     { return true, nil }
func cmdHost(args map[string]any) (bool, any)     { return true, nil }
func cmdRegRead(args map[string]any) (bool, any)  { return true, nil }
func cmdRegWrite(args map[string]any) (bool, any) { return true, nil }
func cmdSvcs(args map[string]any) (bool, any)     { return true, nil }
func cmdSvcCtl(args map[string]any) (bool, any)   { return true, nil }

func (c *client) shoot()        {}
func handleInput(*protocol.Msg) {}
