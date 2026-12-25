## kexts=$(kexstat | awk '{print $6}')

for k in $(kextfind); do

	kexutil -x $k


	if [[ $? -ne 0 ]]; then
	
	kextunload -b $k
	
	fi

done
