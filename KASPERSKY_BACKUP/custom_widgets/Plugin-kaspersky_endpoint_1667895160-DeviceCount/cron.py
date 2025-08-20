
import os
import sqlite3

PLUGIN_NAME=PLUGIN_NAME='kaspersky_endpoint_1667895160'

def Hostname(): 
   
    results_hostname_dict = {'totalCount':0}

    Path = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)
   
    if os.path.exists(Path):
        
        file_name = 'kaspersky_asset_info.db3'
        full_path = Path+'/'+file_name

        conn = sqlite3.connect(full_path)   
        c = conn.cursor()
        
        query1 = "select count(*) from kaspersky_asset_info;"
        
        totalCount_hostname = c.execute(query1).fetchall()[0][0]

        conn.commit()
        conn.close()

        results_hostname_dict['totalCount']=totalCount_hostname
    
    return results_hostname_dict

def create_query(full_db_path, time, argData=None):
  
    output = Hostname()
    print (output)
    return output

def create_query_new(full_db_path, time, argData=None):
    
    data_dict ={}
    output = Hostname()
    data_list = []

    data_tuple = ('Count', output['totalCount'])
    data_list.append(data_tuple)
        
    data_dict['data'] = data_list
    
    return data_dict

if __name__ == "__main__":
    create_query('',24)
    # create_query_new('',24)
    # httpEvents()