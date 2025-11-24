kexts=$(kextstat | awk '{print $6}')

for k in $(kextfind); do

   kextutil -x $k 
  
   if [[ $? -ne 0 ]]; then
      
       kextunload -b $k 

   fi

done 
