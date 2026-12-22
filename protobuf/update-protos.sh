#!/bin/bash
set -euo pipefail

update_proto() {
	case "$1" in
	  Signal-Android)
	  	# 8.34.2
	  	git_revision="515db93fb48206d63406cbfb48c5816f6af1d9e2"
        ;;
	  Signal-Desktop)
	  	git_revision="v8.17.0"
        ;;
	esac
	curl -LsOf https://raw.githubusercontent.com/signalapp/${1}/${git_revision}/${2}
}

update_proto Signal-Android lib/libsignal-service/src/main/protowire/Groups.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/Provisioning.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/SignalService.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/StickerResources.proto
update_proto Signal-Android lib/libsignal-service/src/main/protowire/StorageService.proto
update_proto Signal-Android core/network/src/main/protowire/WebSocketResources.proto

update_proto Signal-Desktop protos/DeviceName.proto
